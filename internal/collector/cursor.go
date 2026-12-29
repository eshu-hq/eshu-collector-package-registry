// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"io"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

const (
	// CursorDigestVersion names the cursor_value scheme: the fact-set content
	// digest (packageFreshnessHint). Bump it to force every stored cursor to
	// miss.
	CursorDigestVersion = "pkg-registry-cursor-v1"
	// UnconfirmedCursorValue is the sentinel cursor_value emitted on committed
	// partial or degraded complete results (and empty-digest or invalid-update
	// fallbacks). Advancing to it with empty ETag and metadata causes core's
	// CompareAndAdvanceCursorQuery to clear any prior ETag and metadata so the
	// next claim runs an unconditional full emit instead of stranding the graph
	// on degraded data.
	UnconfirmedCursorValue = "package-registry-unconfirmed"
	// FullReconcileMaxAge is the longest a stored cursor may short-circuit a
	// claim before a full read and a full fact emit are forced. It bounds how
	// long a host-side loss of facts stays unrepaired.
	FullReconcileMaxAge = 24 * time.Hour
	// clockSkewTolerance is how far ahead of this claim's clock a stored
	// full_at may sit before the cursor is distrusted. A future full_at would
	// otherwise postpone the age cap indefinitely.
	clockSkewTolerance = 5 * time.Minute
)

// Closed reason tokens that accompany a cursor decision on stderr.
const (
	reasonNoCursor      = "no_cursor"
	reasonUnconfirmed   = "unconfirmed"
	reasonGuardMismatch = "guard_mismatch"
	reasonBackstopDue   = "backstop_due"
	reasonClockSkew     = "clock_skew"
	reasonNoDigest      = "no_digest"
	reasonDigestMatch   = "digest_match"
	reasonDigestChanged = "digest_changed"
	reasonETagMatch     = "etag_not_modified"
	reasonPartial       = "partial"
	reasonDegraded      = "degraded"
	reasonInvalidUpdate = "invalid_update"
)

// cursorInput is the host-owned cursor state for one claim, as extracted from
// Request.Config["host_scope_cursor"]. The zero value is a cursor miss.
type cursorInput struct {
	state scopecursor.State
	// found reports a valid injected cursor.
	found bool
	// invalidReason is the closed reason token when an injected cursor was
	// ignored as malformed.
	invalidReason string
}

// cursorPlan is the pre-read verdict on whether a stored cursor can be trusted
// for this claim.
type cursorPlan struct {
	fingerprint string
	// resume reports a valid, guard-matched, in-date cursor that holds a
	// digest: a matching content digest or a 304 may end the claim unchanged.
	resume   bool
	decision scopecursor.Decision
	reason   string
}

func planCursor(in cursorInput, fingerprint string, now time.Time) cursorPlan {
	plan := cursorPlan{fingerprint: fingerprint, decision: scopecursor.DecisionAdvanced}
	state := in.state
	switch {
	case in.invalidReason != "":
		plan.decision, plan.reason = scopecursor.DecisionIgnoredInvalid, in.invalidReason
	case !in.found:
		plan.decision, plan.reason = scopecursor.DecisionMiss, reasonNoCursor
	case isUnconfirmedCursorValue(state.CursorValue):
		plan.reason = reasonUnconfirmed
	case !scopecursor.GuardMatch(state, fingerprint, CursorDigestVersion):
		plan.reason = reasonGuardMismatch
	case fullAtAhead(state, now):
		plan.decision, plan.reason = scopecursor.DecisionBackstopForced, reasonClockSkew
	case scopecursor.BackstopDue(state, now, FullReconcileMaxAge):
		plan.decision, plan.reason = scopecursor.DecisionBackstopForced, reasonBackstopDue
	case state.CursorValue == "":
		plan.reason = reasonNoDigest
	default:
		plan.resume = true
	}
	return plan
}

func isUnconfirmedCursorValue(value string) bool {
	return strings.TrimSpace(value) == UnconfirmedCursorValue
}

func fullAtOf(state scopecursor.State) (time.Time, bool) {
	raw := state.Metadata[scopecursor.MetaFullAt]
	if raw == "" {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

// fullAtAhead reports a stored full_at later than this claim's clock allows.
func fullAtAhead(state scopecursor.State, now time.Time) bool {
	fullAt, ok := fullAtOf(state)
	return ok && fullAt.After(now.Add(clockSkewTolerance))
}

// unchangedResult is the zero-fact result the host completes without writing
// facts. hint carries the stored digest the claim confirmed.
func unchangedResult(claim sdk.Claim, observedAt time.Time, hint string, latencyMS int) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultUnchanged,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:            claim.GenerationID,
			ObservedAt:    observedAt.UTC(),
			FreshnessHint: hint,
		},
		Statuses: []sdk.Status{{
			Class:           sdk.StatusProgress,
			FactCount:       0,
			SourceLatencyMS: latencyMS,
		}},
	}
}

// degradedResult reports a complete result that still carries a warning: a
// status warning count, a partial or warning status, or a warning fact. Such a
// scan must clear generation.freshness_hint and advance the cursor to
// UnconfirmedCursorValue so the next claim runs an unconditional full emit.
func degradedResult(result sdk.Result) bool {
	for _, status := range result.Statuses {
		if status.WarningCount > 0 || status.Partial || status.Class == sdk.StatusWarning {
			return true
		}
	}
	for _, fact := range result.Facts {
		if fact.Kind == FactKindWarning {
			return true
		}
	}
	return false
}

// LogCursorDecision writes one bounded scope_cursor JSON diagnostic line to w.
// SDK scopecursor.LogDecision normalizes every reason outside its invalid-reason
// set to "other", which collapses this collector's closed sub-reasons
// (partial, unconfirmed, digest_match, digest_changed, etag_not_modified, and
// so on). This helper preserves the identical wire JSON shape with an explicit
// closed allowlist: any decision or reason outside the closed sets records as
// "other" so an untrusted string can never leak onto stderr.
func LogCursorDecision(w io.Writer, decision scopecursor.Decision, reason string) {
	if w == nil {
		return
	}
	record := struct {
		Event          string               `json:"event"`
		CursorDecision scopecursor.Decision `json:"cursor_decision"`
		Reason         string               `json:"reason,omitempty"`
	}{
		Event:          "scope_cursor",
		CursorDecision: boundedCursorDecision(decision),
		Reason:         boundedCursorReason(reason),
	}
	if err := json.NewEncoder(w).Encode(record); err != nil {
		return
	}
}

func boundedCursorDecision(decision scopecursor.Decision) scopecursor.Decision {
	switch decision {
	case scopecursor.DecisionMiss,
		scopecursor.DecisionUnchanged,
		scopecursor.DecisionAdvanced,
		scopecursor.DecisionHeld,
		scopecursor.DecisionIgnoredInvalid,
		scopecursor.DecisionBackstopForced:
		return decision
	default:
		return scopecursor.Decision("other")
	}
}

func boundedCursorReason(reason string) string {
	switch reason {
	case "",
		reasonNoCursor,
		reasonUnconfirmed,
		reasonGuardMismatch,
		reasonBackstopDue,
		reasonClockSkew,
		reasonNoDigest,
		reasonDigestMatch,
		reasonDigestChanged,
		reasonETagMatch,
		reasonPartial,
		reasonDegraded,
		reasonInvalidUpdate,
		scopecursor.InvalidReasonNotObject,
		scopecursor.InvalidReasonDecodeFailed,
		scopecursor.InvalidReasonBoundsExceeded,
		scopecursor.InvalidReasonInvalidTime,
		scopecursor.InvalidReasonInvalidMetadata:
		return reason
	default:
		return "other"
	}
}
