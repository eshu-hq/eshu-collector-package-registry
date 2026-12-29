// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

// hostCursorRun drives one claim with the given extra Request.Config keys and
// returns the exact result bytes plus the claim outcome.
func hostCursorRun(t *testing.T, extra map[string]any) (stdout []byte, outcome ClaimOutcome) {
	t.Helper()
	const scopeID = "npm://registry.npmjs.org/left-pad"
	const metadataURL = "https://registry.invalid/left-pad"
	observed := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	handler := Handler{
		Provider: stubProvider{documents: map[string]MetadataDocument{
			metadataURL: {
				Body:       []byte(`{"name": "left-pad", "versions": {"1.3.0": {"dist": {"tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}}`),
				SourceURI:  metadataURL,
				ObservedAt: observed,
			},
		}},
		Now: func() time.Time { return observed },
	}
	config := testConfig(npmTarget(scopeID, metadataURL))
	maps.Copy(config, extra)
	claim := testClaim(scopeID)
	claim.Deadline = observed.Add(time.Hour)
	outcome = handler.HandleClaim(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          config,
	})
	encoded, err := json.Marshal(outcome.Result)
	if err != nil {
		t.Fatalf("json.Marshal(result) error = %v", err)
	}
	return encoded, outcome
}

// TestHostScopeCursorIsTolerated pins that a valid, absent, or malformed
// host_scope_cursor never changes the SDK result and never fails the claim:
// a malformed cursor fails open to a full collection and names one closed
// reason token, never the value.
func TestHostScopeCursorIsTolerated(t *testing.T) {
	t.Parallel()

	baseline, baselineOutcome := hostCursorRun(t, nil)
	if baselineOutcome.Result.State != sdk.ResultComplete {
		t.Fatalf("baseline State=%q, want complete", baselineOutcome.Result.State)
	}
	if baselineOutcome.Decision != scopecursor.DecisionMiss {
		t.Fatalf("baseline decision = %q, want miss", baselineOutcome.Decision)
	}

	valid := map[string]any{
		"cursor_value": "v1",
		"etag":         "abc",
		"serial":       "42",
		"watermark_at": "2026-10-24T11:00:00Z",
		"metadata":     map[string]any{"config_fingerprint": "f", "digest_version": "1"},
		"cas_version":  float64(3),
		"updated_at":   "2026-10-24T11:00:00Z",
	}
	oversized := map[string]any{"cursor_value": strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}
	cases := []struct {
		name       string
		cursor     any
		wantReason string
	}{
		{"valid", valid, ""},
		{"nil", nil, ""},
		{"empty object", map[string]any{}, ""},
		{"oversized", oversized, scopecursor.InvalidReasonBoundsExceeded},
		{"not an object", "garbage", scopecursor.InvalidReasonNotObject},
		{"unknown field", map[string]any{"surprise": true}, scopecursor.InvalidReasonDecodeFailed},
		{"bad timestamp", map[string]any{"watermark_at": "not-a-time"}, scopecursor.InvalidReasonInvalidTime},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, outcome := hostCursorRun(t, map[string]any{scopecursor.HostConfigKey: tc.cursor})
			if outcome.Result.State != sdk.ResultComplete {
				t.Fatalf("State=%q, want complete (never terminal)", outcome.Result.State)
			}
			if !bytes.Equal(got, baseline) {
				t.Fatalf("result differs from the no-cursor run:\n got: %s\nwant: %s", got, baseline)
			}
			if outcome.Cursor == nil || outcome.Cursor.Hold || outcome.Cursor.CursorValue == "" {
				t.Fatalf("Cursor = %+v, want a full-collection advance", outcome.Cursor)
			}
			if tc.wantReason == "" {
				if outcome.Decision == scopecursor.DecisionIgnoredInvalid {
					t.Fatalf("decision = %q for a tolerated cursor", outcome.Decision)
				}
				return
			}
			if outcome.Decision != scopecursor.DecisionIgnoredInvalid || outcome.Reason != tc.wantReason {
				t.Fatalf("decision = %q/%q, want ignored_invalid/%q", outcome.Decision, outcome.Reason, tc.wantReason)
			}
			if strings.Contains(outcome.Reason, "xxxx") || strings.Contains(outcome.Reason, "garbage") {
				t.Fatalf("reason echoes the cursor value: %q", outcome.Reason)
			}
		})
	}
}

func TestParseSettingsToleratesHostScopeCursor(t *testing.T) {
	t.Parallel()

	for _, cursor := range []any{map[string]any{"cursor_value": "v1"}, "garbage", nil, 7} {
		config := testConfig(npmTarget("npm://registry.npmjs.org/left-pad", "https://registry.invalid/left-pad"))
		config[scopecursor.HostConfigKey] = cursor
		if _, err := ParseSettings(config, "package-registry-qa", func(string) string { return "" }); err != nil {
			t.Fatalf("ParseSettings(cursor=%v) error = %v, want nil", cursor, err)
		}
		if _, ok := config[scopecursor.HostConfigKey]; !ok {
			t.Fatal("ParseSettings mutated the caller's config map")
		}
	}
}

// TestLogCursorDecisionPreservesClosedReasonsAndBoundsUntrusted proves
// LogCursorDecision retains the collector's closed reason tokens and SDK
// invalid reasons while collapsing unknown decisions and reasons to "other".
func TestLogCursorDecisionPreservesClosedReasonsAndBoundsUntrusted(t *testing.T) {
	t.Parallel()

	// Nil writer is a safe no-op.
	LogCursorDecision(nil, scopecursor.DecisionMiss, reasonNoCursor)

	preserved := []string{
		reasonNoCursor, reasonUnconfirmed, reasonGuardMismatch, reasonBackstopDue,
		reasonClockSkew, reasonNoDigest, reasonDigestMatch, reasonDigestChanged,
		reasonETagMatch, reasonPartial, reasonDegraded, reasonInvalidUpdate,
		scopecursor.InvalidReasonNotObject, scopecursor.InvalidReasonDecodeFailed,
		scopecursor.InvalidReasonBoundsExceeded, scopecursor.InvalidReasonInvalidTime,
		scopecursor.InvalidReasonInvalidMetadata,
	}
	for _, reason := range preserved {
		var buf bytes.Buffer
		LogCursorDecision(&buf, scopecursor.DecisionAdvanced, reason)
		var rec map[string]string
		if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
			t.Fatalf("Unmarshal(%q) error = %v", buf.String(), err)
		}
		if rec["event"] != "scope_cursor" || rec["cursor_decision"] != string(scopecursor.DecisionAdvanced) || rec["reason"] != reason {
			t.Fatalf("LogCursorDecision(advanced, %q) = %v, want exact reason preserved", reason, rec)
		}
	}

	var emptyReason bytes.Buffer
	LogCursorDecision(&emptyReason, scopecursor.DecisionHeld, "")
	if strings.Contains(emptyReason.String(), `"reason"`) {
		t.Fatalf("empty reason was not omitted: %q", emptyReason.String())
	}

	var untrusted bytes.Buffer
	LogCursorDecision(&untrusted, scopecursor.Decision("https://secret-decision.example"), "secret-reason-value")
	var rec map[string]string
	if err := json.Unmarshal(untrusted.Bytes(), &rec); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", untrusted.String(), err)
	}
	if rec["cursor_decision"] != "other" || rec["reason"] != "other" {
		t.Fatalf("untrusted LogCursorDecision = %v, want other/other", rec)
	}
	if strings.Contains(untrusted.String(), "secret") {
		t.Fatalf("LogCursorDecision leaked untrusted value: %q", untrusted.String())
	}
}
