// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"errors"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

func baseDoc() []byte {
	return packument(map[string]map[string]any{"1.3.0": nil})
}

// firstClaim runs a claim with no stored cursor and returns its outcome.
func firstClaim(t *testing.T, provider MetadataProvider) ClaimOutcome {
	t.Helper()
	outcome, _ := cursorRun{provider: provider}.handle(t)
	if outcome.Result.State != sdk.ResultComplete || len(outcome.Result.Facts) == 0 {
		t.Fatalf("first claim State=%q facts=%d, want a complete scan with facts", outcome.Result.State, len(outcome.Result.Facts))
	}
	return outcome
}

func TestFirstClaimAdvancesCursor(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	outcome := firstClaim(t, provider)
	mustValidate(t, outcome.Result)
	update := outcome.Cursor
	if update == nil || update.Hold {
		t.Fatalf("Cursor = %+v, want an advance", update)
	}
	if want := packageFreshnessHint(outcome.Result.Facts); update.CursorValue != want || want == "" {
		t.Fatalf("CursorValue = %q, want the fact-set digest %q", update.CursorValue, want)
	}
	if update.ETag != `"v1"` {
		t.Fatalf("ETag = %q, want the registry ETag", update.ETag)
	}
	if got := update.Metadata[scopecursor.MetaDigestVersion]; got != "pkg-registry-cursor-v1" {
		t.Fatalf("digest_version = %q", got)
	}
	if got := update.Metadata[scopecursor.MetaFullAt]; got != cursorT0.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want the claim start", got)
	}
	if fp := update.Metadata[scopecursor.MetaConfigFingerprint]; len(fp) != 64 {
		t.Fatalf("config_fingerprint = %q, want SHA-256 hex", fp)
	}
	if outcome.Decision != scopecursor.DecisionMiss || outcome.Reason != reasonNoCursor {
		t.Fatalf("decision = %q/%q, want miss/no_cursor", outcome.Decision, outcome.Reason)
	}
	if calls := provider.sent(); len(calls) != 1 || calls[0] != "" {
		t.Fatalf("first fetch sent If-None-Match %q, want none", calls)
	}
	if err := scopecursor.ValidateUpdate(update); err != nil {
		t.Fatalf("ValidateUpdate() error = %v", err)
	}
}

func TestSecondClaimNotModifiedIsUnchangedWithZeroFacts(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	first := firstClaim(t, provider)

	later := cursorT0.Add(2 * time.Hour)
	second, _ := cursorRun{provider: provider, now: later, cursor: storedCursor(first.Cursor)}.handle(t)

	if calls := provider.sent(); len(calls) != 2 || calls[1] != `"v1"` {
		t.Fatalf("fetches sent %q, want the stored ETag as If-None-Match on claim 2", calls)
	}
	result := second.Result
	if result.State != sdk.ResultUnchanged || len(result.Facts) != 0 {
		t.Fatalf("second claim State=%q facts=%d, want unchanged with zero facts", result.State, len(result.Facts))
	}
	if len(result.Statuses) != 1 || result.Statuses[0].Class != sdk.StatusProgress || result.Statuses[0].FactCount != 0 {
		t.Fatalf("Statuses = %+v, want one progress status with FactCount 0", result.Statuses)
	}
	mustValidate(t, result)
	update := second.Cursor
	if update == nil || update.Hold || update.CursorValue != first.Cursor.CursorValue || update.ETag != `"v1"` {
		t.Fatalf("Cursor = %+v, want the stored digest and ETag carried forward", update)
	}
	if got := update.Metadata[scopecursor.MetaFullAt]; got != cursorT0.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want the original full emit time (not %s)", got, later)
	}
	if second.Decision != scopecursor.DecisionUnchanged || second.Reason != reasonETagMatch {
		t.Fatalf("decision = %q/%q, want unchanged/etag_not_modified", second.Decision, second.Reason)
	}
}

func TestSecondClaimDigestMatchIsUnchangedWithoutETag(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc()}
	first := firstClaim(t, provider)
	if first.Cursor.ETag != "" {
		t.Fatalf("ETag = %q, want none from a registry that sends none", first.Cursor.ETag)
	}

	second, _ := cursorRun{provider: provider, now: cursorT0.Add(3 * time.Hour), cursor: storedCursor(first.Cursor)}.handle(t)
	if second.Result.State != sdk.ResultUnchanged || len(second.Result.Facts) != 0 {
		t.Fatalf("State=%q facts=%d, want unchanged with zero facts on a digest match", second.Result.State, len(second.Result.Facts))
	}
	mustValidate(t, second.Result)
	if second.Result.Generation.FreshnessHint != first.Cursor.CursorValue {
		t.Fatalf("FreshnessHint = %q, want the confirmed digest", second.Result.Generation.FreshnessHint)
	}
	if got := second.Cursor.Metadata[scopecursor.MetaFullAt]; got != cursorT0.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want it kept at the last full emit", got)
	}
	if second.Decision != scopecursor.DecisionUnchanged || second.Reason != reasonDigestMatch {
		t.Fatalf("decision = %q/%q, want unchanged/digest_match", second.Decision, second.Reason)
	}
}

func TestDigestMatchRefreshesRotatedETag(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	first := firstClaim(t, provider)
	provider.etag = `"v2"` // registry rotated the tag, facts are the same

	second, _ := cursorRun{provider: provider, now: cursorT0.Add(time.Hour), cursor: storedCursor(first.Cursor)}.handle(t)
	if second.Result.State != sdk.ResultUnchanged {
		t.Fatalf("State=%q, want unchanged (digest still matches)", second.Result.State)
	}
	if second.Cursor.ETag != `"v2"` {
		t.Fatalf("ETag = %q, want the newly observed tag", second.Cursor.ETag)
	}
	if got := second.Cursor.Metadata[scopecursor.MetaFullAt]; got != cursorT0.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want the original", got)
	}
}

func TestChangedPackageForcesFullEmit(t *testing.T) {
	t.Parallel()

	cases := map[string]map[string]map[string]any{
		"version added":      {"1.3.0": nil, "1.4.0": nil},
		"version deprecated": {"1.3.0": {"deprecated": "use something else"}},
		"version replaced":   {"1.9.9": nil},
	}
	for name, changed := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
			first := firstClaim(t, provider)
			provider.doc = packument(changed)
			provider.etag = `"v2"`

			second, _ := cursorRun{provider: provider, now: cursorT0.Add(time.Hour), cursor: storedCursor(first.Cursor)}.handle(t)
			if second.Result.State != sdk.ResultComplete || len(second.Result.Facts) == 0 {
				t.Fatalf("State=%q facts=%d, want a full complete emit", second.Result.State, len(second.Result.Facts))
			}
			update := second.Cursor
			if update == nil || update.Hold || update.CursorValue == first.Cursor.CursorValue || update.ETag != `"v2"` {
				t.Fatalf("Cursor = %+v, want an advance to the new digest and ETag", update)
			}
			later := cursorT0.Add(time.Hour).Format(time.RFC3339)
			if update.Metadata[scopecursor.MetaFullAt] != later {
				t.Fatalf("full_at = %q, want %s after a full emit", update.Metadata[scopecursor.MetaFullAt], later)
			}
			if second.Decision != scopecursor.DecisionAdvanced || second.Reason != reasonDigestChanged {
				t.Fatalf("decision = %q/%q, want advanced/digest_changed", second.Decision, second.Reason)
			}
		})
	}
}

func TestYankedPyPIVersionForcesFullEmit(t *testing.T) {
	t.Parallel()

	const scope = "pypi://pypi.org/requests"
	const url = "https://registry.invalid/requests/json"
	target := map[string]any{
		"provider": "pypi", "ecosystem": "pypi", "registry": "https://pypi.org/pypi",
		"scope_id": scope, "packages": []any{"requests"}, "metadata_url": url,
	}
	doc := func(yanked bool) []byte {
		y := "false"
		if yanked {
			y = "true"
		}
		return []byte(`{"info":{"name":"requests","version":"2.0.0"},"releases":{"2.0.0":[{"packagetype":"sdist","url":"https://files.example.com/requests-2.0.0.tar.gz","filename":"requests-2.0.0.tar.gz","size":7,"upload_time_iso_8601":"2026-01-02T03:04:05Z","yanked":` + y + `,"digests":{"sha256":"abc"}}]}}`)
	}
	provider := &etagProvider{doc: doc(false), etag: `"y1"`}
	run := func(now time.Time, cursor any) ClaimOutcome {
		var out ClaimOutcome
		// etagProvider serves the fixture URL for any target.
		out, _ = cursorRun{provider: provider, now: now, cursor: cursor, target: target}.handleScope(t, scope)
		return out
	}
	first := run(cursorT0, nil)
	if first.Result.State != sdk.ResultComplete || first.Cursor == nil {
		t.Fatalf("first State=%q Cursor=%+v", first.Result.State, first.Cursor)
	}
	provider.doc, provider.etag = doc(true), `"y2"`
	second := run(cursorT0.Add(time.Hour), storedCursor(first.Cursor))
	if second.Result.State != sdk.ResultComplete || len(second.Result.Facts) == 0 {
		t.Fatalf("State=%q facts=%d, want a full emit after a yank", second.Result.State, len(second.Result.Facts))
	}
	if second.Cursor.CursorValue == first.Cursor.CursorValue {
		t.Fatal("yank did not change the digest")
	}
}

func TestStoredETagIsNotSentWhenCursorIsNotTrusted(t *testing.T) {
	t.Parallel()

	baseProvider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	first := firstClaim(t, baseProvider)
	stored := func(mutate func(map[string]any)) map[string]any {
		cursor := storedCursor(first.Cursor)
		mutate(cursor)
		return cursor
	}
	meta := func(cursor map[string]any) map[string]any {
		metadata, ok := cursor["metadata"].(map[string]any)
		if !ok {
			t.Fatal("stored cursor has no metadata object")
		}
		return metadata
	}

	cases := []struct {
		name       string
		cursor     any
		now        time.Time
		target     map[string]any
		wantReason string
		wantDec    scopecursor.Decision
	}{
		{"config fingerprint mismatch", stored(func(c map[string]any) { meta(c)[scopecursor.MetaConfigFingerprint] = strings.Repeat("0", 64) }), cursorT0.Add(time.Hour), nil, reasonGuardMismatch, scopecursor.DecisionAdvanced},
		{"digest version mismatch", stored(func(c map[string]any) { meta(c)[scopecursor.MetaDigestVersion] = "pkg-registry-cursor-v0" }), cursorT0.Add(time.Hour), nil, reasonGuardMismatch, scopecursor.DecisionAdvanced},
		{"config changed", storedCursor(first.Cursor), cursorT0.Add(time.Hour), func() map[string]any {
			target := npmTarget(cursorScopeID, cursorMetadataURL)
			target["version_limit"] = 7
			return target
		}(), reasonGuardMismatch, scopecursor.DecisionAdvanced},
		{"age cap exactly 24h", storedCursor(first.Cursor), cursorT0.Add(24 * time.Hour), nil, reasonBackstopDue, scopecursor.DecisionBackstopForced},
		{"age cap past 24h", storedCursor(first.Cursor), cursorT0.Add(25 * time.Hour), nil, reasonBackstopDue, scopecursor.DecisionBackstopForced},
		{"no full_at", stored(func(c map[string]any) { delete(meta(c), scopecursor.MetaFullAt) }), cursorT0.Add(time.Hour), nil, reasonBackstopDue, scopecursor.DecisionBackstopForced},
		{"full_at in the future", stored(func(c map[string]any) {
			meta(c)[scopecursor.MetaFullAt] = cursorT0.Add(48 * time.Hour).Format(time.RFC3339)
		}), cursorT0.Add(time.Hour), nil, reasonClockSkew, scopecursor.DecisionBackstopForced},
		{"no digest stored", stored(func(c map[string]any) { delete(c, "cursor_value") }), cursorT0.Add(time.Hour), nil, reasonNoDigest, scopecursor.DecisionAdvanced},
		{"malformed cursor", map[string]any{"cursor_value": strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}, cursorT0.Add(time.Hour), nil, scopecursor.InvalidReasonBoundsExceeded, scopecursor.DecisionIgnoredInvalid},
		{"not an object", "garbage", cursorT0.Add(time.Hour), nil, scopecursor.InvalidReasonNotObject, scopecursor.DecisionIgnoredInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
			second, _ := cursorRun{provider: provider, now: tc.now, cursor: tc.cursor, target: tc.target}.handle(t)
			if calls := provider.sent(); len(calls) != 1 || calls[0] != "" {
				t.Fatalf("fetch sent If-None-Match %q, want none for an untrusted cursor", calls)
			}
			if second.Result.State != sdk.ResultComplete || len(second.Result.Facts) == 0 {
				t.Fatalf("State=%q facts=%d, want a full emit", second.Result.State, len(second.Result.Facts))
			}
			if second.Cursor == nil || second.Cursor.Hold || second.Cursor.Metadata[scopecursor.MetaFullAt] != tc.now.Format(time.RFC3339) {
				t.Fatalf("Cursor = %+v, want an advance with a fresh full_at", second.Cursor)
			}
			if second.Decision != tc.wantDec || second.Reason != tc.wantReason {
				t.Fatalf("decision = %q/%q, want %q/%q", second.Decision, second.Reason, tc.wantDec, tc.wantReason)
			}
		})
	}
}

func TestJustInsideAgeCapStaysUnchanged(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	first := firstClaim(t, provider)
	second, _ := cursorRun{provider: provider, now: cursorT0.Add(24*time.Hour - time.Second), cursor: storedCursor(first.Cursor)}.handle(t)
	if second.Result.State != sdk.ResultUnchanged {
		t.Fatalf("State=%q, want unchanged one second inside the 24h age cap", second.Result.State)
	}
}

func TestPartialResultEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	first := firstClaim(t, provider)

	cases := map[string]*etagProvider{
		"too large metadata": {err: newMetadataTooLargeError(maxMetadataDocumentBytes)},
		"version truncation": {doc: packument(map[string]map[string]any{"1.0.0": nil, "1.1.0": nil, "1.2.0": nil}), etag: `"t"`},
	}
	for name, failing := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			target := npmTarget(cursorScopeID, cursorMetadataURL)
			target["version_limit"] = 1
			for _, cursor := range []any{nil, storedCursor(first.Cursor)} {
				out, _ := cursorRun{provider: failing, now: cursorT0.Add(time.Hour), cursor: cursor, target: target}.handle(t)
				if out.Result.State != sdk.ResultPartial {
					t.Fatalf("State=%q, want partial", out.Result.State)
				}
				if out.Result.Generation.FreshnessHint != "" {
					t.Fatalf("FreshnessHint = %q, want empty on partial result", out.Result.Generation.FreshnessHint)
				}
				assertUnconfirmedSentinel(t, out, reasonPartial)
			}
		})
	}
}

func TestDegradedCompleteResultEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	claim := testClaim(cursorScopeID)
	cases := map[string]sdk.Result{
		"warning count": {State: sdk.ResultComplete, Claim: claim, Statuses: []sdk.Status{{Class: sdk.StatusComplete, WarningCount: 1}}},
		"partial flag":  {State: sdk.ResultComplete, Claim: claim, Statuses: []sdk.Status{{Class: sdk.StatusComplete, Partial: true}}},
		"warning class": {State: sdk.ResultComplete, Claim: claim, Statuses: []sdk.Status{{Class: sdk.StatusWarning}}},
		"warning fact":  {State: sdk.ResultComplete, Claim: claim, Facts: []sdk.Fact{{Kind: FactKindWarning}}},
	}
	for name, result := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result.Generation.FreshnessHint = "stale-clean-digest"
			cur := &claimCursor{planned: true, plan: planCursor(cursorInput{}, "fp", cursorT0), now: cursorT0}
			out := finishCursor(result, cur)
			if out.Result.Generation.FreshnessHint != "" {
				t.Fatalf("FreshnessHint = %q, want empty on degraded complete result", out.Result.Generation.FreshnessHint)
			}
			assertUnconfirmedSentinel(t, out, reasonDegraded)
		})
	}
}

func TestRetryableAndTerminalResultsNeverCarryCursor(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	first := firstClaim(t, provider)
	stored := storedCursor(first.Cursor)

	cases := map[string]struct {
		provider MetadataProvider
		target   map[string]any
		want     sdk.ResultState
	}{
		"retryable 503":        {&etagProvider{err: RegistryFailure{Class: RegistryFailureRetryable, StatusCode: 503}}, nil, sdk.ResultRetryable},
		"retryable transport":  {&etagProvider{err: RegistryFailure{Class: RegistryFailureRetryable, Operation: "fetch_metadata", Cause: errors.New("dial tcp: boom")}}, nil, sdk.ResultRetryable},
		"terminal unknown err": {&etagProvider{err: errors.New("boom")}, nil, sdk.ResultTerminal},
		"terminal auth denied": {&etagProvider{err: RegistryFailure{Class: RegistryFailureAuthDenied, StatusCode: 401}}, nil, sdk.ResultTerminal},
		"terminal bad config":  {&etagProvider{}, map[string]any{"scope_id": "npm://other"}, sdk.ResultTerminal},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, _ := cursorRun{provider: tc.provider, now: cursorT0.Add(time.Hour), cursor: stored, target: tc.target}.handle(t)
			if out.Result.State != tc.want {
				t.Fatalf("State=%q, want %q", out.Result.State, tc.want)
			}
			if out.Cursor != nil {
				t.Fatalf("Cursor = %+v, want none on a %s result", out.Cursor, tc.want)
			}
			if err := encodeForTest(out); err != nil {
				t.Fatalf("Encode() error = %v", err)
			}
		})
	}
}

func TestNotModifiedWithoutConditionalRequestFailsTerminal(t *testing.T) {
	t.Parallel()

	// A provider that answers NotModified to a request that carried no ETag
	// is broken; the claim must not turn that into an unchanged result.
	provider := notModifiedAlways{}
	out, _ := cursorRun{provider: provider}.handle(t)
	if out.Result.State != sdk.ResultTerminal || out.Cursor != nil {
		t.Fatalf("State=%q Cursor=%+v, want terminal with no cursor", out.Result.State, out.Cursor)
	}
}

func TestEmptyDigestEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	claim := testClaim(cursorScopeID)
	state := scopecursor.State{CursorValue: "", Metadata: scopecursor.NewMetadata("fp", CursorDigestVersion, cursorT0, nil)}
	in := cursorInput{state: state, found: true}
	cur := &claimCursor{in: in, planned: true, plan: planCursor(in, "fp", cursorT0.Add(time.Hour)), now: cursorT0, etag: `"e"`}
	if cur.plan.resume {
		t.Fatal("a cursor with no digest must not be trusted")
	}
	result := sdk.Result{State: sdk.ResultComplete, Claim: claim}
	out := finishCursor(result, cur)
	if out.Result.State != sdk.ResultComplete || out.Result.Generation.FreshnessHint != "" {
		t.Fatalf("result = %+v, want complete with empty freshness hint", out.Result)
	}
	assertUnconfirmedSentinel(t, out, reasonNoDigest)
}

func TestOversizedETagIsDroppedNotFatal(t *testing.T) {
	t.Parallel()

	long := `"` + strings.Repeat("e", scopecursor.MaxETagBytes) + `"`
	provider := &etagProvider{doc: baseDoc(), etag: long}
	out, _ := cursorRun{provider: provider}.handle(t)
	if out.Result.State != sdk.ResultComplete || out.Cursor == nil || out.Cursor.ETag != "" {
		t.Fatalf("State=%q Cursor=%+v, want a complete scan whose cursor omits the unusable ETag", out.Result.State, out.Cursor)
	}
	if err := encodeForTest(out); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
}

func TestCursorUpdateBoundViolationFallsBackToSentinel(t *testing.T) {
	t.Parallel()

	bad := &scopecursor.Update{CursorValue: strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}
	for _, state := range []sdk.ResultState{sdk.ResultComplete, sdk.ResultPartial} {
		out := withUpdate(ClaimOutcome{Result: sdk.Result{State: state, Generation: sdk.Generation{FreshnessHint: "stale"}}}, bad, scopecursor.DecisionAdvanced, "r")
		if out.Result.Generation.FreshnessHint != "" {
			t.Fatalf("state=%q FreshnessHint=%q, want cleared", state, out.Result.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinel(t, out, reasonInvalidUpdate)
	}
	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal, ""} {
		out := withUpdate(ClaimOutcome{Result: sdk.Result{State: state}}, bad, scopecursor.DecisionAdvanced, "r")
		if out.Cursor != nil || out.Decision != "" {
			t.Fatalf("state=%q outcome = %+v, want invalid update dropped with no cursor", state, out)
		}
	}
}

func TestCursorAndLogsCarryNoURLOrSecret(t *testing.T) {
	t.Parallel()

	const secret = "s3cr3t-token-value"
	target := npmTarget(cursorScopeID, "https://user:"+secret+"@registry.invalid/left-pad?token="+secret)
	target["auth_mode"] = "token_env"
	target["bearer_token_env"] = "REGISTRY_TOKEN"
	provider := &etagProvider{doc: baseDoc(), etag: `"v1"`}
	getenv := func(key string) string {
		if key == "REGISTRY_TOKEN" {
			return secret
		}
		return ""
	}
	out, log := cursorRun{provider: provider, target: target, getenv: getenv}.handle(t)
	if out.Cursor == nil {
		t.Fatal("no cursor emitted")
	}
	wire := marshalString(t, out.Cursor) + log
	for _, forbidden := range []string{secret, "registry.invalid", "left-pad", "http", "REGISTRY_TOKEN"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("cursor/log output contains %q: %s", forbidden, wire)
		}
	}
}

func TestFreshnessHintIgnoresGenerationAndClock(t *testing.T) {
	t.Parallel()

	provider := &etagProvider{doc: baseDoc()}
	first, _ := cursorRun{provider: provider, now: cursorT0}.handle(t)
	provider2 := &etagProvider{doc: baseDoc()}
	other := cursorRun{provider: provider2, now: cursorT0.Add(9 * time.Hour)}
	second, _ := other.handleGeneration(t, "generation-9")
	if first.Cursor.CursorValue != second.Cursor.CursorValue || first.Cursor.CursorValue == "" {
		t.Fatalf("digests differ across claims: %q vs %q", first.Cursor.CursorValue, second.Cursor.CursorValue)
	}
}

func TestFinishCursorNeverAdvancesOnFailureStates(t *testing.T) {
	t.Parallel()

	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal} {
		cur := &claimCursor{planned: true, plan: planCursor(cursorInput{}, "fp", cursorT0), now: cursorT0, etag: `"e"`}
		result := sdk.Result{State: state, Claim: testClaim(cursorScopeID)}
		result.Generation.FreshnessHint = "digest"
		if out := finishCursor(result, cur); out.Cursor != nil {
			t.Fatalf("%s result carries cursor %+v", state, out.Cursor)
		}
	}
}
