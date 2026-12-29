// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

// ClaimOutcome is what one claim reports: the SDK result, the optional
// top-level cursor update, and the closed cursor decision for stderr.
type ClaimOutcome struct {
	Result sdk.Result
	// Cursor is nil on retryable and terminal results and whenever the
	// claim could not plan a cursor; an explicit UnconfirmedCursorValue
	// sentinel advance (hold=false, empty ETag/metadata) on a committed
	// partial, degraded complete, empty-digest, or invalid-update-fallback
	// scan; a clean advance or unchanged refresh otherwise.
	Cursor *scopecursor.Update
	// Decision is the closed cursor_decision label; empty when no
	// scope_cursor stderr line should be emitted (such as retryable or
	// terminal claims with no invalid host cursor).
	Decision scopecursor.Decision
	// Reason is the closed reason token, possibly empty.
	Reason string
}

// claimCursor carries the cursor state of one claim between the read path and
// the final cursor decision.
type claimCursor struct {
	in      cursorInput
	planned bool
	plan    cursorPlan
	// recorder records this claim's telemetry; nil disables metrics.
	recorder *telemetryRecorder
	// ecosystem is the claimed target's ecosystem, set by begin for use as
	// an allowlisted metric/span label.
	ecosystem string
	// now is the claim start, the clock for the age cap and the new full_at.
	now time.Time
	// sentETag is the If-None-Match value the fetch carried, if any.
	sentETag string
	// etag is the validated ETag of the registry answer, if any.
	etag string
	// notModified reports a 304 that ended the claim unchanged.
	notModified bool
}

// Handle runs one claim through HandleClaim and returns only the SDK result,
// discarding the cursor update and stderr decision metadata. Any
// host_scope_cursor in request.Config is still evaluated (including conditional
// ETag fetches and ResultUnchanged short-circuits). cmd/collector calls
// HandleClaim so it can encode the cursor update and log the cursor decision.
func (h Handler) Handle(ctx context.Context, request Request) sdk.Result {
	return h.HandleClaim(ctx, request).Result
}

// HandleClaim runs one claim and returns the SDK result together with the
// optional cursor update the host persists and the closed stderr cursor
// decision. A malformed host_scope_cursor fails open to a full collection.
func (h Handler) HandleClaim(ctx context.Context, request Request) ClaimOutcome {
	started := h.now()
	ctx, span := h.startSpan(ctx, SpanObserve)
	recorder, err := newTelemetryRecorder(h.Meter)
	if err != nil {
		// Metrics are best-effort: a broken meter never fails a claim.
		recorder = nil
	}
	state, found, stripped, invalid := scopecursor.ExtractFromConfig(request.Config)
	request.Config = stripped
	cur := &claimCursor{in: cursorInput{state: state, found: found, invalidReason: invalid}, recorder: recorder}
	result := h.handle(ctx, request, cur)
	outcome := finishCursor(result, cur)
	recorder.recordClaim(ctx, claimObservation{
		ecosystem:    cur.ecosystem,
		state:        outcome.Result.State,
		failureClass: resultFailureClass(outcome.Result),
		facts:        outcome.Result.Facts,
		latency:      h.now().Sub(started),
	})
	finishSpan(span, outcome.Result.State, len(outcome.Result.Facts), resultFailureClass(outcome.Result))
	return outcome
}

// begin plans the cursor once the claimed target is known.
func (c *claimCursor) begin(claim sdk.Claim, settings Settings, target FetchTarget, derived bool, started time.Time) {
	c.planned = true
	c.ecosystem = string(target.Base.Ecosystem)
	c.now = started
	c.plan = planCursor(c.in, configFingerprint(claim, settings, target, derived), started)
}

// conditional returns target carrying the stored ETag when the cursor is
// trusted. A stored unconfirmed sentinel never sends If-None-Match, even if
// tampered with metadata or an ETag. Providers other than the single-request
// HTTP fetch ignore it.
func (c *claimCursor) conditional(target FetchTarget) FetchTarget {
	if !c.plan.resume || c.in.state.CursorValue == "" || isUnconfirmedCursorValue(c.in.state.CursorValue) {
		return target
	}
	if etag := cleanETag(c.in.state.ETag); etag != "" {
		target.IfNoneMatch = etag
		c.sentETag = etag
	}
	return target
}

// notModifiedResult ends a claim unchanged after a 304 answer to the stored
// ETag. No metadata is read and no fact is emitted.
func (h Handler) notModifiedResult(claim sdk.Claim, started time.Time, cur *claimCursor, document MetadataDocument) sdk.Result {
	latency := h.now().Sub(started)
	if cur.sentETag == "" || cur.in.state.CursorValue == "" || isUnconfirmedCursorValue(cur.in.state.CursorValue) {
		// A 304 with no conditional request or against an unconfirmed cursor is
		// a provider fault, not a state this claim can describe.
		h.logFailure(claim, FailureInvalidEvidence, "not_modified", 0, 0, 0)
		return failureResult(claim, started, Failure{Class: FailureInvalidEvidence, Terminal: true}, latency)
	}
	result := unchangedResult(claim, started, cur.in.state.CursorValue, latencyMillis(latency))
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		h.logFailure(claim, FailureInvalidEvidence, "validate_result", 0, 0, 0)
		return failureResult(claim, started, Failure{Class: FailureInvalidEvidence, Terminal: true}, latency)
	}
	cur.notModified = true
	cur.etag = firstNonBlank(cleanETag(document.ETag), cur.sentETag)
	return result
}

// finishCursor turns the final result into the cursor outcome. It keys on the
// final state, so a budget or validator terminal can never advance or confirm
// a cursor.
func finishCursor(result sdk.Result, cur *claimCursor) ClaimOutcome {
	out := ClaimOutcome{Result: result}
	if cur.in.invalidReason != "" {
		out.Decision, out.Reason = scopecursor.DecisionIgnoredInvalid, cur.in.invalidReason
	}
	if !cur.planned {
		return out
	}
	switch result.State {
	case sdk.ResultPartial:
		return unconfirmedOutcome(out, reasonPartial)
	case sdk.ResultUnchanged:
		if cur.notModified {
			return withUpdate(out, confirmUpdate(cur, cur.etag), scopecursor.DecisionUnchanged, reasonETagMatch)
		}
		return out
	case sdk.ResultComplete:
		return completeOutcome(out, cur)
	default:
		return out
	}
}

func unconfirmedUpdate() *scopecursor.Update {
	return &scopecursor.Update{CursorValue: UnconfirmedCursorValue}
}

// unconfirmedOutcome clears generation.freshness_hint and emits the explicit
// unconfirmed sentinel advance (hold=false, empty ETag/serial/watermark/metadata)
// so core overwrites any prior ETag and metadata and forces an unconditional
// full emit on the next claim.
func unconfirmedOutcome(out ClaimOutcome, reason string) ClaimOutcome {
	out.Result.Generation.FreshnessHint = ""
	out.Cursor = unconfirmedUpdate()
	out.Decision, out.Reason = scopecursor.DecisionAdvanced, reason
	return out
}

// completeOutcome decides a complete result: emit the unconfirmed sentinel when
// degraded or missing a usable digest, unchanged when the fact digest still
// equals the trusted stored one, else advance.
func completeOutcome(out ClaimOutcome, cur *claimCursor) ClaimOutcome {
	result := out.Result
	if degradedResult(result) {
		return unconfirmedOutcome(out, reasonDegraded)
	}
	digest := strings.TrimSpace(result.Generation.FreshnessHint)
	if digest == "" || isUnconfirmedCursorValue(digest) {
		// No usable digest means nothing stable to confirm; clear any prior
		// ETag and metadata so the next claim runs an unconditional full emit.
		return unconfirmedOutcome(out, reasonNoDigest)
	}
	if cur.plan.resume && !isUnconfirmedCursorValue(cur.in.state.CursorValue) && digest == cur.in.state.CursorValue {
		unchanged := unchangedResult(result.Claim, result.Generation.ObservedAt, digest, sourceLatencyMS(result))
		if _, err := sdk.NewValidator(Contract()).ValidateResult(unchanged); err == nil {
			out.Result = unchanged
			return withUpdate(out, confirmUpdate(cur, cur.etag), scopecursor.DecisionUnchanged, reasonDigestMatch)
		}
	}
	update := &scopecursor.Update{
		CursorValue: digest,
		ETag:        cur.etag,
		Metadata:    scopecursor.NewMetadata(cur.plan.fingerprint, CursorDigestVersion, cur.now, nil),
	}
	decision, reason := cur.plan.decision, cur.plan.reason
	if cur.plan.resume {
		decision, reason = scopecursor.DecisionAdvanced, reasonDigestChanged
	}
	return withUpdate(out, update, decision, reason)
}

// confirmUpdate refreshes a stored cursor after a no-change claim: the digest
// and the guards carry forward and full_at stays at the last real full emit,
// so the age cap still forces a periodic full reconcile.
func confirmUpdate(cur *claimCursor, etag string) *scopecursor.Update {
	fullAt, _ := fullAtOf(cur.in.state)
	return &scopecursor.Update{
		CursorValue: cur.in.state.CursorValue,
		ETag:        etag,
		Metadata:    scopecursor.NewMetadata(cur.plan.fingerprint, CursorDigestVersion, fullAt, nil),
	}
}

// withUpdate attaches update unless it breaks a wire bound, in which case a
// committed result falls back to the unconfirmed sentinel advance instead of
// leaving a prior stored cursor pinned or failing at encode. Retryable and
// terminal results never carry a cursor.
func withUpdate(out ClaimOutcome, update *scopecursor.Update, decision scopecursor.Decision, reason string) ClaimOutcome {
	if err := scopecursor.ValidateUpdate(update); err != nil {
		switch out.Result.State {
		case sdk.ResultComplete, sdk.ResultPartial, sdk.ResultUnchanged:
			return unconfirmedOutcome(out, reasonInvalidUpdate)
		default:
			out.Cursor = nil
			return out
		}
	}
	out.Cursor = update
	out.Decision, out.Reason = decision, reason
	return out
}

func sourceLatencyMS(result sdk.Result) int {
	for _, status := range result.Statuses {
		return status.SourceLatencyMS
	}
	return 0
}
