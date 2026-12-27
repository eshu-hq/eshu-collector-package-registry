// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

// ClaimOutcome is what one claim reports: the SDK result, the optional
// top-level cursor update, and the closed cursor decision for stderr.
type ClaimOutcome struct {
	Result sdk.Result
	// Cursor is nil on retryable and terminal results and whenever the
	// claim could not plan a cursor; a hold on a partial or degraded scan;
	// an advance or refresh otherwise.
	Cursor *scopecursor.Update
	// Decision is the closed cursor_decision label; empty when nothing needs
	// logging.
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
	// now is the claim start, the clock for the age cap and the new full_at.
	now time.Time
	// sentETag is the If-None-Match value the fetch carried, if any.
	sentETag string
	// etag is the validated ETag of the registry answer, if any.
	etag string
	// notModified reports a 304 that ended the claim unchanged.
	notModified bool
}

// Handle runs one claim and returns only the SDK result. It ignores the cursor
// outcome; cmd/collector uses HandleClaim.
func (h Handler) Handle(ctx context.Context, request Request) sdk.Result {
	return h.HandleClaim(ctx, request).Result
}

// HandleClaim runs one claim and returns the result with the cursor update the
// host persists. A malformed host_scope_cursor fails open to a full collection.
func (h Handler) HandleClaim(ctx context.Context, request Request) ClaimOutcome {
	state, found, stripped, invalid := scopecursor.ExtractFromConfig(request.Config)
	request.Config = stripped
	cur := &claimCursor{in: cursorInput{state: state, found: found, invalidReason: invalid}}
	result := h.handle(ctx, request, cur)
	return finishCursor(result, cur)
}

// begin plans the cursor once the claimed target is known.
func (c *claimCursor) begin(claim sdk.Claim, settings Settings, target FetchTarget, derived bool, started time.Time) {
	c.planned = true
	c.now = started
	c.plan = planCursor(c.in, configFingerprint(claim, settings, target, derived), started)
}

// conditional returns target carrying the stored ETag when the cursor is
// trusted. Providers other than the single-request HTTP fetch ignore it.
func (c *claimCursor) conditional(target FetchTarget) FetchTarget {
	if !c.plan.resume {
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
	if cur.sentETag == "" || cur.in.state.CursorValue == "" {
		// A 304 with no conditional request is a provider fault, not a state
		// this claim can describe.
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
		return heldOutcome(out, reasonPartial)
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

func heldOutcome(out ClaimOutcome, reason string) ClaimOutcome {
	out.Cursor = scopecursor.Hold()
	out.Decision, out.Reason = scopecursor.DecisionHeld, reason
	return out
}

// completeOutcome decides a complete result: hold when degraded, unchanged
// when the fact digest still equals the trusted stored one, else advance.
func completeOutcome(out ClaimOutcome, cur *claimCursor) ClaimOutcome {
	result := out.Result
	if degradedResult(result) {
		return heldOutcome(out, reasonDegraded)
	}
	digest := result.Generation.FreshnessHint
	if digest == "" {
		// No digest means nothing stable to persist or compare.
		return out
	}
	if cur.plan.resume && digest == cur.in.state.CursorValue {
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

// withUpdate attaches update unless it breaks a wire bound, in which case the
// claim ships its result with no cursor change instead of failing at encode.
func withUpdate(out ClaimOutcome, update *scopecursor.Update, decision scopecursor.Decision, reason string) ClaimOutcome {
	if err := scopecursor.ValidateUpdate(update); err != nil {
		out.Cursor = nil
		return out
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
