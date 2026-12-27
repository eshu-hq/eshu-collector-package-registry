// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

// assertUnconfirmedSentinel verifies that out carries the exact unconfirmed
// sentinel advance: hold=false, cursor_value=UnconfirmedCursorValue, empty
// ETag/serial/watermark/metadata, DecisionAdvanced, and the expected reason.
func assertUnconfirmedSentinel(t *testing.T, out ClaimOutcome, wantReason string) {
	t.Helper()
	if out.Cursor == nil {
		t.Fatal("Cursor = nil, want unconfirmed sentinel advance")
	}
	if out.Cursor.Hold {
		t.Fatalf("Cursor = %+v, want hold=false sentinel advance (never hold=true)", out.Cursor)
	}
	if out.Cursor.CursorValue != UnconfirmedCursorValue {
		t.Fatalf("Cursor.CursorValue = %q, want %q", out.Cursor.CursorValue, UnconfirmedCursorValue)
	}
	if out.Cursor.ETag != "" || out.Cursor.Serial != "" || out.Cursor.WatermarkAt != "" || len(out.Cursor.Metadata) != 0 {
		t.Fatalf("Cursor = %+v, want empty etag, serial, watermark_at, and metadata", out.Cursor)
	}
	if out.Decision != scopecursor.DecisionAdvanced || out.Reason != wantReason {
		t.Fatalf("decision = %q/%q, want advanced/%q", out.Decision, out.Reason, wantReason)
	}
	if err := encodeForTest(out); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
}

// applyCursorUpdate simulates core Eshu's collector_scope_cursors transition:
// nil or Hold leaves the prior stored cursor untouched (pinning its ETag,
// cursor_value, and metadata), while a non-hold advance executes
// CompareAndAdvanceCursorQuery and replaces cursor_value, etag, serial,
// watermark_at, and metadata with the update's values.
func applyCursorUpdate(prior map[string]any, update *scopecursor.Update, observedAt time.Time) map[string]any {
	if update == nil || update.Hold {
		if prior == nil {
			return nil
		}
		cloned := map[string]any{}
		maps.Copy(cloned, prior)
		return cloned
	}
	raw, err := json.Marshal(update)
	if err != nil {
		panic(err)
	}
	next := map[string]any{}
	if err := json.Unmarshal(raw, &next); err != nil {
		panic(err)
	}
	var cas float64
	if prior != nil {
		if v, ok := prior["cas_version"].(float64); ok {
			cas = v
		}
	}
	next["cas_version"] = cas + 1
	next["updated_at"] = observedAt.UTC().Format(time.RFC3339)
	return next
}

// TestCleanPartialCleanSkipsETagAndCommitsFull proves the arbiter stale-cursor
// invariant: after Claim 1 (clean A) advances with ETag/digest and Claim 2
// commits a partial or degraded generation B, Claim 3 (clean A returning) must
// NOT send If-None-Match, must NOT emit ResultUnchanged, and must commit A in
// full so the graph is never stranded on degraded B. Mutating the sentinel
// advance back to scopecursor.Hold() causes Claim 3 to send If-None-Match (or
// match digest(A)) and fail this test.
func TestCleanPartialCleanSkipsETagAndCommitsFull(t *testing.T) {
	t.Parallel()

	t.Run("etag_clean_partial_too_large_clean", func(t *testing.T) {
		t.Parallel()

		t1 := cursorT0
		t2 := cursorT0.Add(time.Hour)
		t3 := cursorT0.Add(2 * time.Hour)

		provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
		claim1, _ := cursorRun{provider: provider, now: t1}.handle(t)
		if claim1.Result.State != sdk.ResultComplete || len(claim1.Result.Facts) == 0 {
			t.Fatalf("claim 1 State=%q facts=%d, want complete with facts", claim1.Result.State, len(claim1.Result.Facts))
		}
		digestA := claim1.Result.Generation.FreshnessHint
		stored := applyCursorUpdate(nil, claim1.Cursor, t1)

		// Claim 2 hits metadata_too_large and commits a partial warning generation.
		provider.err = newMetadataTooLargeError(maxMetadataDocumentBytes)
		claim2, _ := cursorRun{provider: provider, now: t2, cursor: stored}.handle(t)
		if claim2.Result.State != sdk.ResultPartial {
			t.Fatalf("claim 2 State=%q, want partial", claim2.Result.State)
		}
		if claim2.Result.Generation.FreshnessHint != "" {
			t.Fatalf("claim 2 FreshnessHint = %q, want empty", claim2.Result.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinel(t, claim2, reasonPartial)
		stored = applyCursorUpdate(stored, claim2.Cursor, t2)

		// Claim 3 sees clean A with the exact same ETag "v1" and digest(A).
		provider.err = nil
		provider.doc = baseDoc()
		provider.etag = `"v1"`
		claim3, _ := cursorRun{provider: provider, now: t3, cursor: stored}.handle(t)

		calls := provider.sent()
		if len(calls) != 3 || calls[2] != "" {
			t.Fatalf("If-None-Match sequence = %q, want empty on claim 3", calls)
		}
		if claim3.Result.State != sdk.ResultComplete {
			t.Fatalf("claim 3 State=%q, want complete (never unchanged after partial)", claim3.Result.State)
		}
		if len(claim3.Result.Facts) != len(claim1.Result.Facts) {
			t.Fatalf("claim 3 facts=%d, want full emit %d", len(claim3.Result.Facts), len(claim1.Result.Facts))
		}
		if claim3.Result.Generation.FreshnessHint != digestA {
			t.Fatalf("claim 3 FreshnessHint=%q, want %q", claim3.Result.Generation.FreshnessHint, digestA)
		}
		if claim3.Cursor == nil || claim3.Cursor.Hold || claim3.Cursor.CursorValue != digestA || claim3.Cursor.ETag != `"v1"` {
			t.Fatalf("claim 3 Cursor=%+v, want clean advance with digest A and ETag", claim3.Cursor)
		}
		if claim3.Cursor.Metadata[scopecursor.MetaFullAt] != t3.Format(time.RFC3339) {
			t.Fatalf("claim 3 full_at=%q, want %s", claim3.Cursor.Metadata[scopecursor.MetaFullAt], t3.Format(time.RFC3339))
		}
		if claim3.Decision != scopecursor.DecisionAdvanced || claim3.Reason != reasonUnconfirmed {
			t.Fatalf("claim 3 decision=%q/%q, want advanced/unconfirmed", claim3.Decision, claim3.Reason)
		}
	})

	t.Run("etag_clean_partial_truncated_clean_same_config", func(t *testing.T) {
		t.Parallel()

		t1 := cursorT0
		t2 := cursorT0.Add(time.Hour)
		t3 := cursorT0.Add(2 * time.Hour)
		target := npmTarget(cursorScopeID, cursorMetadataURL)
		target["version_limit"] = 1

		provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
		claim1, _ := cursorRun{provider: provider, now: t1, target: target}.handle(t)
		if claim1.Result.State != sdk.ResultComplete || len(claim1.Result.Facts) == 0 {
			t.Fatalf("claim 1 State=%q facts=%d, want complete", claim1.Result.State, len(claim1.Result.Facts))
		}
		stored := applyCursorUpdate(nil, claim1.Cursor, t1)

		// Claim 2 sees 2 versions with version_limit=1 -> truncated partial.
		provider.doc = packument(map[string]map[string]any{"1.3.0": nil, "1.4.0": nil})
		provider.etag = `"v2"`
		claim2, _ := cursorRun{provider: provider, now: t2, cursor: stored, target: target}.handle(t)
		if claim2.Result.State != sdk.ResultPartial || claim2.Result.Generation.FreshnessHint != "" {
			t.Fatalf("claim 2 State=%q FreshnessHint=%q, want partial with empty hint", claim2.Result.State, claim2.Result.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinel(t, claim2, reasonPartial)
		stored = applyCursorUpdate(stored, claim2.Cursor, t2)

		// Claim 3 sees the original 1-version doc A with ETag "v1".
		provider.doc = baseDoc()
		provider.etag = `"v1"`
		claim3, _ := cursorRun{provider: provider, now: t3, cursor: stored, target: target}.handle(t)
		calls := provider.sent()
		if len(calls) != 3 || calls[2] != "" {
			t.Fatalf("If-None-Match sequence = %q, want empty on claim 3", calls)
		}
		if claim3.Result.State != sdk.ResultComplete || len(claim3.Result.Facts) != len(claim1.Result.Facts) {
			t.Fatalf("claim 3 State=%q facts=%d, want complete with %d facts", claim3.Result.State, len(claim3.Result.Facts), len(claim1.Result.Facts))
		}
	})

	t.Run("digest_only_clean_partial_clean", func(t *testing.T) {
		t.Parallel()

		t1 := cursorT0
		t2 := cursorT0.Add(time.Hour)
		t3 := cursorT0.Add(2 * time.Hour)

		provider := &etagProvider{doc: baseDoc()} // no ETag
		claim1, _ := cursorRun{provider: provider, now: t1}.handle(t)
		stored := applyCursorUpdate(nil, claim1.Cursor, t1)

		provider.err = newMetadataTooLargeError(maxMetadataDocumentBytes)
		claim2, _ := cursorRun{provider: provider, now: t2, cursor: stored}.handle(t)
		assertUnconfirmedSentinel(t, claim2, reasonPartial)
		stored = applyCursorUpdate(stored, claim2.Cursor, t2)

		provider.err = nil
		claim3, _ := cursorRun{provider: provider, now: t3, cursor: stored}.handle(t)
		if claim3.Result.State != sdk.ResultComplete || len(claim3.Result.Facts) != len(claim1.Result.Facts) {
			t.Fatalf("claim 3 State=%q facts=%d, want complete with %d facts (not digest_match unchanged)", claim3.Result.State, len(claim3.Result.Facts), len(claim1.Result.Facts))
		}
	})

	t.Run("clean_degraded_complete_clean", func(t *testing.T) {
		t.Parallel()

		t1 := cursorT0
		t2 := cursorT0.Add(time.Hour)
		t3 := cursorT0.Add(2 * time.Hour)

		provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
		claim1, _ := cursorRun{provider: provider, now: t1}.handle(t)
		stored := applyCursorUpdate(nil, claim1.Cursor, t1)

		// Synthesize a degraded ResultComplete that initially carries A's digest
		// in FreshnessHint (same facts, warning status).
		degraded := claim1.Result
		degraded.Statuses = []sdk.Status{{Class: sdk.StatusComplete, WarningCount: 1, FactCount: len(degraded.Facts)}}
		cur2 := &claimCursor{
			planned: true,
			plan:    planCursor(cursorInput{found: true, state: scopecursor.State{CursorValue: claim1.Cursor.CursorValue, ETag: claim1.Cursor.ETag, Metadata: claim1.Cursor.Metadata}}, claim1.Cursor.Metadata[scopecursor.MetaConfigFingerprint], t2),
			now:     t2,
			etag:    `"v1"`,
		}
		claim2 := finishCursor(degraded, cur2)
		if claim2.Result.Generation.FreshnessHint != "" {
			t.Fatalf("claim 2 FreshnessHint=%q, want cleared (never stale clean digest)", claim2.Result.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinel(t, claim2, reasonDegraded)
		stored = applyCursorUpdate(stored, claim2.Cursor, t2)

		claim3, _ := cursorRun{provider: provider, now: t3, cursor: stored}.handle(t)
		calls := provider.sent()
		if len(calls) != 2 || calls[1] != "" {
			t.Fatalf("If-None-Match sequence = %q, want empty on claim 3", calls)
		}
		if claim3.Result.State != sdk.ResultComplete || len(claim3.Result.Facts) != len(claim1.Result.Facts) {
			t.Fatalf("claim 3 State=%q facts=%d, want complete with %d facts", claim3.Result.State, len(claim3.Result.Facts), len(claim1.Result.Facts))
		}
	})
}

// TestUnconfirmedSentinelNeverSendsETagOrMatchesUnchanged proves that a stored
// unconfirmed sentinel (normal, tampered with valid metadata/ETag, whitespace-
// padded, or followed by another partial/degraded claim) can never trigger
// If-None-Match or ResultUnchanged.
func TestUnconfirmedSentinelNeverSendsETagOrMatchesUnchanged(t *testing.T) {
	t.Parallel()

	seedProvider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	seed := firstClaim(t, seedProvider)
	validMeta := map[string]any{}
	for k, v := range seed.Cursor.Metadata {
		validMeta[k] = v
	}

	tampered := func(val string) map[string]any {
		meta := map[string]any{}
		maps.Copy(meta, validMeta)
		return map[string]any{
			"cursor_value": val,
			"etag":         `"v1"`,
			"metadata":     meta,
			"cas_version":  float64(2),
			"updated_at":   cursorT0.Format(time.RFC3339),
		}
	}
	normal := map[string]any{
		"cursor_value": UnconfirmedCursorValue,
		"cas_version":  float64(2),
		"updated_at":   cursorT0.Format(time.RFC3339),
	}

	cases := map[string]map[string]any{
		"normal sentinel":            normal,
		"tampered with etag+meta":    tampered(UnconfirmedCursorValue),
		"tampered whitespace padded": tampered(" " + UnconfirmedCursorValue + " "),
	}
	for name, cursor := range cases {
		t.Run(name+"_clean_claim3", func(t *testing.T) {
			t.Parallel()

			provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
			out, _ := cursorRun{provider: provider, now: cursorT0.Add(time.Hour), cursor: cursor}.handle(t)
			if calls := provider.sent(); len(calls) != 1 || calls[0] != "" {
				t.Fatalf("sent If-None-Match %q, want none for stored sentinel", calls)
			}
			if out.Result.State != sdk.ResultComplete || len(out.Result.Facts) == 0 {
				t.Fatalf("State=%q facts=%d, want complete full emit", out.Result.State, len(out.Result.Facts))
			}
			if out.Decision != scopecursor.DecisionAdvanced || out.Reason != reasonUnconfirmed {
				t.Fatalf("decision=%q/%q, want advanced/unconfirmed", out.Decision, out.Reason)
			}
		})
		t.Run(name+"_partial_claim3", func(t *testing.T) {
			t.Parallel()

			provider := &etagProvider{err: newMetadataTooLargeError(maxMetadataDocumentBytes)}
			out, _ := cursorRun{provider: provider, now: cursorT0.Add(time.Hour), cursor: cursor}.handle(t)
			if calls := provider.sent(); len(calls) != 1 || calls[0] != "" {
				t.Fatalf("sent If-None-Match %q, want none for stored sentinel", calls)
			}
			if out.Result.State != sdk.ResultPartial || out.Result.Generation.FreshnessHint != "" {
				t.Fatalf("State=%q FreshnessHint=%q, want partial with empty hint", out.Result.State, out.Result.Generation.FreshnessHint)
			}
			assertUnconfirmedSentinel(t, out, reasonPartial)
		})
	}

	t.Run("tampered_sentinel_with_spurious_304_fails_terminal", func(t *testing.T) {
		t.Parallel()

		out, _ := cursorRun{provider: notModifiedAlways{}, now: cursorT0.Add(time.Hour), cursor: tampered(UnconfirmedCursorValue)}.handle(t)
		if out.Result.State != sdk.ResultTerminal || out.Cursor != nil {
			t.Fatalf("State=%q Cursor=%+v, want terminal with no cursor", out.Result.State, out.Cursor)
		}
	})

	t.Run("complete_with_sentinel_freshness_hint_never_matches_unchanged", func(t *testing.T) {
		t.Parallel()

		claim := testClaim(cursorScopeID)
		state := scopecursor.State{CursorValue: UnconfirmedCursorValue, ETag: `"v1"`, Metadata: seed.Cursor.Metadata}
		in := cursorInput{state: state, found: true}
		cur := &claimCursor{in: in, planned: true, plan: planCursor(in, seed.Cursor.Metadata[scopecursor.MetaConfigFingerprint], cursorT0.Add(time.Hour)), now: cursorT0.Add(time.Hour)}
		result := sdk.Result{State: sdk.ResultComplete, Claim: claim, Generation: sdk.Generation{FreshnessHint: UnconfirmedCursorValue}}
		out := finishCursor(result, cur)
		if out.Result.State != sdk.ResultComplete || out.Result.Generation.FreshnessHint != "" {
			t.Fatalf("State=%q FreshnessHint=%q, want complete with empty hint", out.Result.State, out.Result.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinel(t, out, reasonNoDigest)
	})
}

func TestRetryableAndTerminalCursorDecisions(t *testing.T) {
	t.Parallel()

	seed := firstClaim(t, &etagProvider{doc: baseDoc(), etag: `"v1"`})
	validStored := storedCursor(seed.Cursor)

	// Retryable with a valid stored cursor emits no cursor and no cursor decision.
	out, _ := cursorRun{
		provider: &etagProvider{err: RegistryFailure{Class: RegistryFailureRetryable, StatusCode: 503}},
		now:      cursorT0.Add(time.Hour),
		cursor:   validStored,
	}.handle(t)
	if out.Result.State != sdk.ResultRetryable || out.Cursor != nil || out.Decision != "" {
		t.Fatalf("State=%q Cursor=%+v Decision=%q, want retryable with no cursor and no decision", out.Result.State, out.Cursor, out.Decision)
	}

	// Retryable with a malformed injected cursor still emits no cursor, and logs ignored_invalid.
	outBad, _ := cursorRun{
		provider: &etagProvider{err: RegistryFailure{Class: RegistryFailureRetryable, StatusCode: 503}},
		now:      cursorT0.Add(time.Hour),
		cursor:   "not-an-object",
	}.handle(t)
	if outBad.Result.State != sdk.ResultRetryable || outBad.Cursor != nil || outBad.Decision != scopecursor.DecisionIgnoredInvalid {
		t.Fatalf("State=%q Cursor=%+v Decision=%q, want retryable with no cursor and ignored_invalid", outBad.Result.State, outBad.Cursor, outBad.Decision)
	}
}
