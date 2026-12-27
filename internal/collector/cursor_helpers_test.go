// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

const (
	cursorScopeID     = "npm://registry.npmjs.org/left-pad"
	cursorMetadataURL = "https://registry.invalid/left-pad"
)

var cursorT0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// packument builds one npm packument with the given versions (version ->
// extra fields, merged next to the dist tarball).
func packument(versions map[string]map[string]any) []byte {
	built := map[string]any{}
	for version, extra := range versions {
		entry := map[string]any{"dist": map[string]any{
			"tarball": "https://registry.npmjs.org/left-pad/-/left-pad-" + version + ".tgz",
		}}
		maps.Copy(entry, extra)
		built[version] = entry
	}
	raw, err := json.Marshal(map[string]any{"name": "left-pad", "versions": built})
	if err != nil {
		panic(err)
	}
	return raw
}

// etagProvider is a scripted single-request registry: it records the
// If-None-Match each fetch carried, answers NotModified when the stored ETag
// still matches, and otherwise serves doc with the current ETag.
type etagProvider struct {
	mu    sync.Mutex
	doc   []byte
	etag  string
	err   error
	calls []string
}

func (p *etagProvider) FetchMetadata(_ context.Context, target FetchTarget) (MetadataDocument, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, target.IfNoneMatch)
	if p.err != nil {
		return MetadataDocument{}, p.err
	}
	if target.IfNoneMatch != "" && p.etag != "" && target.IfNoneMatch == p.etag {
		return MetadataDocument{NotModified: true, ETag: p.etag, SourceURI: cursorMetadataURL, ObservedAt: cursorT0}, nil
	}
	return MetadataDocument{Body: p.doc, SourceURI: cursorMetadataURL, ObservedAt: cursorT0, ETag: p.etag}, nil
}

func (p *etagProvider) sent() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

// cursorRun is one claim's inputs.
type cursorRun struct {
	provider MetadataProvider
	now      time.Time
	// cursor is the stored host_scope_cursor value; nil means none injected.
	cursor any
	target map[string]any
	extra  map[string]any
	getenv func(string) string
}

func (r cursorRun) handle(t *testing.T) (ClaimOutcome, string) {
	t.Helper()
	return r.run(t, cursorScopeID, "generation-1")
}

func (r cursorRun) handleScope(t *testing.T, scope string) (ClaimOutcome, string) {
	t.Helper()
	return r.run(t, scope, "generation-1")
}

func (r cursorRun) handleGeneration(t *testing.T, generation string) (ClaimOutcome, string) {
	t.Helper()
	return r.run(t, cursorScopeID, generation)
}

func (r cursorRun) run(t *testing.T, scope, generation string) (ClaimOutcome, string) {
	t.Helper()
	target := r.target
	if target == nil {
		target = npmTarget(cursorScopeID, cursorMetadataURL)
	}
	config := testConfig(target)
	maps.Copy(config, r.extra)
	if r.cursor != nil {
		config[scopecursor.HostConfigKey] = r.cursor
	}
	now := r.now
	if now.IsZero() {
		now = cursorT0
	}
	var log strings.Builder
	handler := Handler{Provider: r.provider, Now: func() time.Time { return now }, Log: &log, Getenv: r.getenv}
	claim := testClaim(scope)
	claim.GenerationID = generation
	claim.Deadline = now.Add(time.Hour)
	outcome := handler.HandleClaim(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          config,
	})
	return outcome, log.String()
}

// storedCursor renders an update the way the host injects it on the next
// claim: the update fields plus the host-owned cas_version and updated_at.
func storedCursor(update *scopecursor.Update) map[string]any {
	raw, err := json.Marshal(update)
	if err != nil {
		panic(err)
	}
	cursor := map[string]any{}
	if err := json.Unmarshal(raw, &cursor); err != nil {
		panic(err)
	}
	cursor["cas_version"] = float64(1)
	cursor["updated_at"] = cursorT0.Format(time.RFC3339)
	return cursor
}

func mustValidate(t *testing.T, result sdk.Result) {
	t.Helper()
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
}

func marshalString(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// notModifiedAlways answers NotModified to every fetch, even one that sent no
// If-None-Match.
type notModifiedAlways struct{}

func (notModifiedAlways) FetchMetadata(context.Context, FetchTarget) (MetadataDocument, error) {
	return MetadataDocument{NotModified: true}, nil
}

// encodeForTest runs the outcome through the same encoder cmd/collector uses,
// so a cursor that breaks a wire bound fails here.
func encodeForTest(out ClaimOutcome) error {
	var sink strings.Builder
	return scopecursor.Encode(&sink, out.Result, out.Cursor)
}

func errorsAs(err error, target any) bool { return errors.As(err, target) }
