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

	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

// hostCursorRun drives one claim with the given extra Request.Config keys and
// returns the exact stdout bytes plus the stderr diagnostic text.
func hostCursorRun(t *testing.T, extra map[string]any) (stdout []byte, stderr string, result sdk.Result) {
	t.Helper()
	const scopeID = "npm://registry.npmjs.org/left-pad"
	const metadataURL = "https://registry.invalid/left-pad"
	observed := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	var log bytes.Buffer
	handler := Handler{
		Provider: stubProvider{documents: map[string]MetadataDocument{
			metadataURL: {
				Body:       []byte(`{"name": "left-pad", "versions": {"1.3.0": {"dist": {"tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}}`),
				SourceURI:  metadataURL,
				ObservedAt: observed,
			},
		}},
		Now: func() time.Time { return observed },
		Log: &log,
	}
	config := testConfig(npmTarget(scopeID, metadataURL))
	maps.Copy(config, extra)
	claim := testClaim(scopeID)
	claim.Deadline = observed.Add(time.Hour)
	result = handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          config,
	})
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("json.Marshal(result) error = %v", err)
	}
	return encoded, log.String(), result
}

func TestHostScopeCursorToleranceIsByteIdentical(t *testing.T) {
	t.Parallel()

	baseline, baselineLog, baselineResult := hostCursorRun(t, nil)
	if baselineResult.State != sdk.ResultComplete {
		t.Fatalf("baseline State=%q, want complete", baselineResult.State)
	}
	if baselineLog != "" {
		t.Fatalf("baseline wrote a log line: %q", baselineLog)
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
			got, log, result := hostCursorRun(t, map[string]any{scopecursor.HostConfigKey: tc.cursor})
			if result.State != sdk.ResultComplete {
				t.Fatalf("State=%q, want complete (never terminal)", result.State)
			}
			if !bytes.Equal(got, baseline) {
				t.Fatalf("stdout differs from the no-cursor run:\n got: %s\nwant: %s", got, baseline)
			}
			if bytes.Contains(got, []byte(`"cursor"`)) {
				t.Fatalf("stdout carries a cursor field: %s", got)
			}
			if tc.wantReason == "" {
				if log != "" {
					t.Fatalf("unexpected log line for tolerated cursor: %q", log)
				}
				return
			}
			if strings.Count(log, "\n") != 1 || !strings.Contains(log, `"cursor_decision":"ignored_invalid"`) ||
				!strings.Contains(log, `"reason":"`+tc.wantReason+`"`) {
				t.Fatalf("log = %q, want one ignored_invalid line with reason %q", log, tc.wantReason)
			}
			if strings.Contains(log, "xxxx") || strings.Contains(log, "garbage") {
				t.Fatalf("log echoes the cursor value: %q", log)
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
