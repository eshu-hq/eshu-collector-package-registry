// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	collector "github.com/eshu-hq/eshu-collector-package-registry/internal/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

const packument = `{"name": "left-pad", "versions": {"1.3.0": {"dist": {"tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}}`

// etagRegistry serves one packument with a strong ETag, honors If-None-Match,
// and records every conditional header it saw.
type etagRegistry struct {
	mu       sync.Mutex
	seen     []string
	status   int
	omitETag bool
	body     string
	etag     string
}

// noETag makes the registry omit the ETag header, so only the fact digest can
// confirm that nothing changed.
func (e *etagRegistry) noETag() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.omitETag = true
}

func (e *etagRegistry) setResponse(body, etag string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.body = body
	e.etag = etag
}

func (e *etagRegistry) start(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r.Header.Get("If-None-Match"))
		forced, omit, body, etag := e.status, e.omitETag, e.body, e.etag
		e.mu.Unlock()
		if body == "" {
			body = packument
		}
		if etag == "" {
			etag = `"left-pad-v1"`
		}
		if forced != 0 {
			w.WriteHeader(forced)
			return
		}
		if !omit {
			w.Header().Set("ETag", etag)
		}
		if !omit && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(body)); err != nil {
			t.Errorf("Write() error = %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func runWithCursor(t *testing.T, metadataURL string, cursor map[string]any) (stdout, stderr string) {
	t.Helper()
	return runWithTargetAndCursor(t, metadataURL, 0, cursor)
}

func runWithTargetAndCursor(t *testing.T, metadataURL string, versionLimit int, cursor map[string]any) (stdout, stderr string) {
	t.Helper()
	const scopeID = "npm://registry.npmjs.org/left-pad"
	target := map[string]any{
		"provider": "npm", "ecosystem": "npm", "registry": "https://registry.npmjs.org",
		"scope_id": scopeID, "packages": []any{"left-pad"}, "metadata_url": metadataURL,
	}
	if versionLimit > 0 {
		target["version_limit"] = versionLimit
	}
	config := map[string]any{"targets": []any{target}}
	if cursor != nil {
		config[scopecursor.HostConfigKey] = cursor
	}
	raw, err := json.Marshal(collector.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: claimWithScope(t, scopeID),
		Contract: collector.Contract(), Config: config,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := run(context.Background(), nil, strings.NewReader(string(raw)), &out, &errOut, getenv); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	return out.String(), errOut.String()
}

func decodeWire(t *testing.T, stdout string) scopecursor.WireResult {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(stdout))
	decoder.DisallowUnknownFields()
	var wire scopecursor.WireResult
	if err := decoder.Decode(&wire); err != nil {
		t.Fatalf("stdout is not one SDK result with an optional cursor: %v", err)
	}
	return wire
}

// hostCursor renders an emitted cursor the way the host injects it next claim.
func hostCursor(t *testing.T, update *scopecursor.Update) map[string]any {
	t.Helper()
	raw, err := json.Marshal(update)
	if err != nil {
		t.Fatal(err)
	}
	cursor := map[string]any{}
	if err := json.Unmarshal(raw, &cursor); err != nil {
		t.Fatal(err)
	}
	cursor["cas_version"] = float64(1)
	if fullAt := update.Metadata[scopecursor.MetaFullAt]; fullAt != "" {
		cursor["updated_at"] = fullAt
	} else {
		cursor["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	}
	return cursor
}

// TestRunClaimSecondClaimIsNotModified drives two claims through the real
// binary entrypoint and the real HTTP client: claim 1 advances the cursor,
// claim 2 sends If-None-Match, gets a 304, and returns an unchanged result
// with zero facts and the full_at of claim 1.
func TestRunClaimSecondClaimIsNotModified(t *testing.T) {
	t.Parallel()

	registry := &etagRegistry{}
	server := registry.start(t)
	metadataURL := server.URL + "/left-pad"

	stdout1, stderr1 := runWithCursor(t, metadataURL, nil)
	first := decodeWire(t, stdout1)
	if first.State != sdk.ResultComplete || first.Cursor == nil || first.Cursor.ETag != `"left-pad-v1"` {
		t.Fatalf("claim 1 State=%q Cursor=%+v, want complete with the registry ETag", first.State, first.Cursor)
	}
	if !strings.Contains(stderr1, `"cursor_decision":"miss"`) || !strings.Contains(stderr1, `"reason":"no_cursor"`) {
		t.Fatalf("claim 1 stderr = %q, want a miss/no_cursor decision line", stderr1)
	}

	stdout2, stderr2 := runWithCursor(t, metadataURL, hostCursor(t, first.Cursor))
	second := decodeWire(t, stdout2)
	if second.State != sdk.ResultUnchanged || len(second.Facts) != 0 {
		t.Fatalf("claim 2 State=%q facts=%d, want unchanged with zero facts", second.State, len(second.Facts))
	}
	if second.Cursor == nil || second.Cursor.CursorValue != first.Cursor.CursorValue ||
		second.Cursor.Metadata[scopecursor.MetaFullAt] != first.Cursor.Metadata[scopecursor.MetaFullAt] {
		t.Fatalf("claim 2 Cursor = %+v, want claim 1's digest and full_at carried forward", second.Cursor)
	}
	if !strings.Contains(stderr2, `"cursor_decision":"unchanged"`) || !strings.Contains(stderr2, `"reason":"etag_not_modified"`) {
		t.Fatalf("claim 2 stderr = %q, want an unchanged/etag_not_modified decision line", stderr2)
	}
	if registry.seen[0] != "" || registry.seen[1] != `"left-pad-v1"` {
		t.Fatalf("If-None-Match seen = %q, want none then the stored ETag", registry.seen)
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(second.Result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
}

// TestRunClaimRetryableEmitsNoCursor pins that a registry outage never writes
// a cursor field, even with a stored cursor present.
func TestRunClaimRetryableEmitsNoCursor(t *testing.T) {
	t.Parallel()

	registry := &etagRegistry{}
	server := registry.start(t)
	metadataURL := server.URL + "/left-pad"
	stdout1, _ := runWithCursor(t, metadataURL, nil)
	first := decodeWire(t, stdout1)

	registry.mu.Lock()
	registry.status = http.StatusServiceUnavailable
	registry.mu.Unlock()
	stdout2, stderr2 := runWithCursor(t, metadataURL, hostCursor(t, first.Cursor))
	if strings.Contains(stdout2, `"cursor"`) {
		t.Fatalf("retryable stdout carries a cursor: %s", stdout2)
	}
	if strings.Contains(stderr2, `"event":"scope_cursor"`) {
		t.Fatalf("retryable stderr unexpectedly logged scope_cursor: %s", stderr2)
	}
	if got := decodeWire(t, stdout2).State; got != sdk.ResultRetryable {
		t.Fatalf("State=%q, want retryable", got)
	}
}

// TestRunClaimCleanPartialCleanThroughBinary proves end-to-end through the
// real binary and HTTP client that a partial claim emits the unconfirmed
// sentinel (clearing stored ETag and metadata), so the next clean claim skips
// If-None-Match and commits the full fact set instead of returning unchanged.
func TestRunClaimCleanPartialCleanThroughBinary(t *testing.T) {
	t.Parallel()

	const twoVersions = `{"name": "left-pad", "versions": {"1.3.0": {"dist": {"tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}, "1.4.0": {"dist": {"tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.4.0.tgz"}}}}`

	registry := &etagRegistry{}
	server := registry.start(t)
	metadataURL := server.URL + "/left-pad"

	// Claim 1: clean A with version_limit=1 and ETag "left-pad-v1".
	stdout1, _ := runWithTargetAndCursor(t, metadataURL, 1, nil)
	first := decodeWire(t, stdout1)
	if first.State != sdk.ResultComplete || first.Cursor == nil || first.Cursor.ETag != `"left-pad-v1"` {
		t.Fatalf("claim 1 State=%q Cursor=%+v, want complete with ETag", first.State, first.Cursor)
	}

	// Claim 2: truncated partial B (2 versions with version_limit=1) emits sentinel.
	registry.setResponse(twoVersions, `"left-pad-v2"`)
	stdout2, stderr2 := runWithTargetAndCursor(t, metadataURL, 1, hostCursor(t, first.Cursor))
	second := decodeWire(t, stdout2)
	if second.State != sdk.ResultPartial || second.Generation.FreshnessHint != "" {
		t.Fatalf("claim 2 State=%q FreshnessHint=%q, want partial with empty freshness_hint", second.State, second.Generation.FreshnessHint)
	}
	if second.Cursor == nil || second.Cursor.Hold || second.Cursor.CursorValue != collector.UnconfirmedCursorValue ||
		second.Cursor.ETag != "" || len(second.Cursor.Metadata) != 0 {
		t.Fatalf("claim 2 Cursor=%+v, want unconfirmed sentinel with empty etag/metadata", second.Cursor)
	}
	if !strings.Contains(stderr2, `"cursor_decision":"advanced"`) || !strings.Contains(stderr2, `"reason":"partial"`) || strings.Contains(stderr2, `"held"`) {
		t.Fatalf("claim 2 stderr=%q, want advanced/partial and never held", stderr2)
	}

	// Claim 3: clean A returns with the original ETag "left-pad-v1".
	registry.setResponse(packument, `"left-pad-v1"`)
	stdout3, stderr3 := runWithTargetAndCursor(t, metadataURL, 1, hostCursor(t, second.Cursor))
	third := decodeWire(t, stdout3)
	if third.State != sdk.ResultComplete || len(third.Facts) != len(first.Facts) {
		t.Fatalf("claim 3 State=%q facts=%d, want complete with %d facts", third.State, len(third.Facts), len(first.Facts))
	}
	if !strings.Contains(stderr3, `"cursor_decision":"advanced"`) || !strings.Contains(stderr3, `"reason":"unconfirmed"`) {
		t.Fatalf("claim 3 stderr=%q, want advanced/unconfirmed", stderr3)
	}
	if len(registry.seen) != 3 || registry.seen[0] != "" || registry.seen[1] != `"left-pad-v1"` || registry.seen[2] != "" {
		t.Fatalf("If-None-Match seen=%q, want none, ETag, then none on claim 3", registry.seen)
	}
}

// TestRunClaimMalformedCursorFailsOpen runs a claim whose host cursor is
// garbage: a full collection and a logged ignored_invalid decision.
func TestRunClaimMalformedCursorFailsOpen(t *testing.T) {
	t.Parallel()

	registry := &etagRegistry{}
	server := registry.start(t)
	stdout, stderr := runWithCursor(t, server.URL+"/left-pad", map[string]any{"surprise": true})
	wire := decodeWire(t, stdout)
	if wire.State != sdk.ResultComplete || len(wire.Facts) == 0 {
		t.Fatalf("State=%q facts=%d, want a full collection", wire.State, len(wire.Facts))
	}
	if !strings.Contains(stderr, `"cursor_decision":"ignored_invalid"`) || strings.Contains(stderr, "surprise") {
		t.Fatalf("stderr = %q, want one ignored_invalid line without the value", stderr)
	}
	if registry.seen[0] != "" {
		t.Fatalf("If-None-Match = %q, want none", registry.seen[0])
	}
}

// TestRunClaimDigestMatchSurvivesRealObservationTime proves the fact digest
// does not move with the wall clock: the real HTTP client stamps time.Now()
// on every fetch, the registry sends no ETag, and a second claim still ends
// unchanged with a digest_match decision and zero facts.
func TestRunClaimDigestMatchSurvivesRealObservationTime(t *testing.T) {
	t.Parallel()

	registry := &etagRegistry{}
	registry.noETag()
	server := registry.start(t)
	metadataURL := server.URL + "/left-pad"

	stdout1, _ := runWithCursor(t, metadataURL, nil)
	first := decodeWire(t, stdout1)
	if first.State != sdk.ResultComplete || first.Cursor == nil || first.Cursor.ETag != "" {
		t.Fatalf("claim 1 State=%q Cursor=%+v, want complete with no ETag", first.State, first.Cursor)
	}
	afterFirst := time.Now()
	for !time.Now().After(afterFirst) {
		runtime.Gosched()
	}

	stdout2, stderr2 := runWithCursor(t, metadataURL, hostCursor(t, first.Cursor))
	second := decodeWire(t, stdout2)
	if second.State != sdk.ResultUnchanged || len(second.Facts) != 0 {
		t.Fatalf("claim 2 State=%q facts=%d, want unchanged with zero facts (digest moved with observed time?)", second.State, len(second.Facts))
	}
	if !strings.Contains(stderr2, `"cursor_decision":"unchanged"`) || !strings.Contains(stderr2, `"reason":"digest_match"`) {
		t.Fatalf("claim 2 stderr = %q, want unchanged/digest_match", stderr2)
	}
	if registry.seen[1] != "" {
		t.Fatalf("claim 2 sent If-None-Match %q with no stored ETag", registry.seen[1])
	}
	if second.Cursor == nil || second.Cursor.Metadata[scopecursor.MetaFullAt] != first.Cursor.Metadata[scopecursor.MetaFullAt] {
		t.Fatalf("claim 2 Cursor = %+v, want full_at carried forward", second.Cursor)
	}
}
