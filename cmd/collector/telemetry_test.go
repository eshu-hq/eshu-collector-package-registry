// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	collector "github.com/eshu-hq/eshu-collector-package-registry/internal/collector"
)

// telemetryRequestJSON builds one npm claim request against metadataURL,
// optionally carrying W3C trace context and a tiny result limit.
func telemetryRequestJSON(t *testing.T, metadataURL string, tc *sdk.TraceContext, maxResultBytes int) string {
	t.Helper()
	const scopeID = "npm://registry.npmjs.org/left-pad"
	config := map[string]any{
		"targets": []any{map[string]any{
			"provider": "npm", "ecosystem": "npm", "registry": "https://registry.npmjs.org",
			"scope_id": scopeID, "packages": []any{"left-pad"}, "metadata_url": metadataURL,
		}},
	}
	if maxResultBytes > 0 {
		config["limits"] = map[string]any{"maxResultBytes": maxResultBytes}
	}
	raw, err := json.Marshal(collector.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claimWithScope(t, scopeID),
		Contract:        collector.Contract(),
		Config:          config,
		TraceContext:    tc,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// decodeWireResult decodes stdout as exactly one wire result.
func decodeWireResult(t *testing.T, stdout []byte) scopecursor.WireResult {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(stdout))
	dec.DisallowUnknownFields()
	var wire scopecursor.WireResult
	if err := dec.Decode(&wire); err != nil {
		t.Fatalf("stdout is not one wire result: %v\nstdout=%s", err, stdout)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout has trailing data: %v %v", extra, err)
	}
	return wire
}

// canonicalRecords returns stderr lines that parse as JSON objects carrying
// an event_name (the canonical telemetrycontract logger schema).
func canonicalRecords(t *testing.T, stderr []byte) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(stderr)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("stderr line is not JSON: %v line=%q", err, line)
		}
		if _, ok := rec["event_name"]; ok {
			records = append(records, rec)
		}
	}
	if len(records) == 0 {
		t.Fatalf("no canonical stderr records in %q", stderr)
	}
	return records
}

// TestRunClaimExportsLiveTelemetryAndCorrelatesTraceparent proves a full
// binary invocation relays eshu_dp_package_registry_* deltas in
// Result.Telemetry, keeps stdout pure, joins req.TraceContext in spans and
// canonical stderr logs, and brackets real work in observe/fetch spans.
func TestRunClaimExportsLiveTelemetryAndCorrelatesTraceparent(t *testing.T) {
	t.Parallel()

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"
	server := fakeRegistry(t)
	recorder := tracetest.NewSpanRecorder()
	var stdout, stderr bytes.Buffer
	err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad",
			&sdk.TraceContext{Traceparent: "00-" + wantTraceID + "-" + parentSpanID + "-01", Tracestate: "eshu=1"}, 0)),
		&stdout, &stderr, getenv, time.Now,
		claimDeps{disableGlobalProviders: true, spanProcessor: recorder})
	if err != nil {
		t.Fatalf("runClaimWithDeps() error = %v stderr=%s", err, stderr.String())
	}
	wire := decodeWireResult(t, stdout.Bytes())
	if wire.State != sdk.ResultComplete || len(wire.Facts) != 3 {
		t.Fatalf("State=%q facts=%d, want complete/3", wire.State, len(wire.Facts))
	}
	if wire.Telemetry == nil {
		t.Fatal("Result.Telemetry = nil, want live deltas")
	}
	if err := wire.Telemetry.Validate(); err != nil {
		t.Fatalf("Telemetry.Validate() error = %v", err)
	}
	names := map[string]bool{}
	for _, c := range wire.Telemetry.Counters {
		names[c.Name] = true
		if !strings.HasPrefix(c.Name, collector.MetricsPrefix) {
			t.Errorf("counter %q lacks prefix", c.Name)
		}
		for k, v := range c.Labels {
			if strings.Contains(v, "://") || strings.Contains(v, "secret") {
				t.Errorf("counter %s label %s leaks %q", c.Name, k, v)
			}
		}
	}
	for _, want := range []string{collector.MetricClaimsTotal, collector.MetricFetchTotal, collector.MetricFactsEmittedTotal} {
		if !names[want] {
			t.Errorf("missing counter %s in %v", want, names)
		}
	}
	histNames := map[string]bool{}
	for _, hs := range wire.Telemetry.Histograms {
		histNames[hs.Name] = true
	}
	for _, want := range []string{collector.MetricClaimDurationSeconds, collector.MetricFetchDurationSeconds, collector.MetricFetchBytes} {
		if !histNames[want] {
			t.Errorf("missing histogram %s in %v", want, histNames)
		}
	}
	// Spans: observe/fetch present, parented, joined to the host trace, and
	// with positive duration after shutdown inside runClaimWithDeps.
	byName := map[string]struct {
		traceID, spanID, parentID string
		code                      codes.Code
	}{}
	for _, sp := range recorder.Ended() {
		byName[sp.Name()] = struct {
			traceID, spanID, parentID string
			code                      codes.Code
		}{sp.SpanContext().TraceID().String(), sp.SpanContext().SpanID().String(), sp.Parent().SpanID().String(), sp.Status().Code}
		if !sp.EndTime().After(sp.StartTime()) {
			t.Errorf("span %s non-positive duration", sp.Name())
		}
	}
	observe, okObs := byName[collector.SpanObserve]
	fetch, okFetch := byName[collector.SpanFetch]
	if !okObs || !okFetch {
		t.Fatalf("spans = %v, want observe+fetch", byName)
	}
	if observe.traceID != wantTraceID || observe.parentID != parentSpanID {
		t.Errorf("observe trace/parent = %s/%s, want %s/%s", observe.traceID, observe.parentID, wantTraceID, parentSpanID)
	}
	if fetch.parentID != observe.spanID || fetch.traceID != wantTraceID {
		t.Errorf("fetch parent/trace = %s/%s, want observe span in host trace", fetch.parentID, fetch.traceID)
	}
	records := canonicalRecords(t, stderr.Bytes())
	last := records[len(records)-1]
	if last["event_name"] != "collector.claim_completed" {
		t.Errorf("last canonical event = %v, want collector.claim_completed", last["event_name"])
	}
	if last["trace_id"] != wantTraceID {
		t.Errorf("canonical trace_id = %v, want %s", last["trace_id"], wantTraceID)
	}
	if strings.Contains(stderr.String(), server.URL) {
		t.Errorf("stderr leaks registry URL: %s", stderr.String())
	}
}

// TestRunClaimTraceparentEnvFallback proves TRACEPARENT/TRACESTATE env vars
// join the host trace when req.TraceContext is absent. It cannot run in
// parallel because it mutates process env via t.Setenv.
func TestRunClaimTraceparentEnvFallback(t *testing.T) {
	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	t.Setenv("TRACEPARENT", "00-"+wantTraceID+"-00f067aa0ba902b7-01")
	t.Setenv("TRACESTATE", "eshu=1")

	server := fakeRegistry(t)
	recorder := tracetest.NewSpanRecorder()
	var stdout, stderr bytes.Buffer
	err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad", nil, 0)),
		&stdout, &stderr, getenv, time.Now,
		claimDeps{disableGlobalProviders: true, spanProcessor: recorder})
	if err != nil {
		t.Fatalf("runClaimWithDeps() error = %v", err)
	}
	_ = decodeWireResult(t, stdout.Bytes())
	found := false
	for _, sp := range recorder.Ended() {
		if sp.Name() == collector.SpanObserve && sp.SpanContext().TraceID().String() == wantTraceID {
			found = true
		}
	}
	if !found {
		t.Fatalf("env traceparent not joined; spans=%v", recorder.Ended())
	}
}

// TestRunClaimCanceledContextStillExportsTelemetry proves
// CollectTelemetry runs under context.WithoutCancel: canceling the claim
// context before handling still yields a result carrying telemetry deltas.
func TestRunClaimCanceledContextStillExportsTelemetry(t *testing.T) {
	t.Parallel()

	server := fakeRegistry(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	err := runClaimWithDeps(ctx, nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad", nil, 0)),
		&stdout, &stderr, getenv, time.Now,
		claimDeps{disableGlobalProviders: true})
	if err != nil {
		t.Fatalf("runClaimWithDeps(canceled) error = %v stderr=%s", err, stderr.String())
	}
	wire := decodeWireResult(t, stdout.Bytes())
	if wire.Telemetry == nil || len(wire.Telemetry.Counters) == 0 {
		t.Fatalf("canceled claim Telemetry = %+v, want recorded deltas", wire.Telemetry)
	}
}

// TestCollectAndAttachCanceledContext proves the helper itself collects
// under WithoutCancel even when the passed context is already canceled.
func TestCollectAndAttachCanceledContext(t *testing.T) {
	t.Parallel()

	req := parseTelemetryReq(t)
	var stderr bytes.Buffer
	tracedCtx, rt, err := bootstrapTelemetry(context.Background(), &stderr, req, claimDeps{disableGlobalProviders: true})
	if err != nil {
		t.Fatalf("bootstrapTelemetry() error = %v", err)
	}
	handler := collector.Handler{Getenv: getenv, Now: time.Now, Meter: rt.Meter(""), Tracer: rt.Tracer("")}
	outcome := handler.HandleClaim(tracedCtx, req)
	canceledCtx, cancel := context.WithCancel(tracedCtx)
	cancel()
	outcome = collectAndAttach(canceledCtx, rt, outcome, req, getenv)
	shutdownRuntime(canceledCtx, rt)
	if outcome.Result.Telemetry == nil {
		t.Fatal("collectAndAttach(canceled) Telemetry = nil, want deltas via WithoutCancel")
	}
}

// TestRunClaimDropsTelemetryOverMaxResultBytes proves a tiny configured
// MaxResultBytes that still admits the facts-only result drops telemetry
// with a canonical WARN instead of exceeding the cap.
func TestRunClaimDropsTelemetryOverMaxResultBytes(t *testing.T) {
	t.Parallel()

	server := fakeRegistry(t)
	// Fixed clock: RFC3339Nano strips trailing fractional-second zeros, so
	// live time.Now values serialize timestamp fields at varying lengths
	// across runs. A deterministic clock keeps calibration and bounded runs
	// byte-identical in timestamp length.
	fixedNow := func() time.Time { return time.Date(2026, 12, 30, 0, 0, 0, 123456789, time.UTC) }
	// First measure the facts-only result size, then set a limit between it
	// and the with-telemetry size by using a limit the handler admits but
	// telemetry exceeds: run once uncapped to learn sizes.
	var out1, err1 bytes.Buffer
	if err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad", nil, 0)),
		&out1, &err1, getenv, fixedNow, claimDeps{disableGlobalProviders: true}); err != nil {
		t.Fatalf("first run error = %v", err)
	}
	wire1 := decodeWireResult(t, out1.Bytes())
	withTelemetry := out1.Len()
	wire1.Telemetry = nil
	rawNoTelemetry, err := scopecursor.MarshalResult(wire1.Result, wire1.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	limit := len(rawNoTelemetry) + 8
	if limit >= withTelemetry {
		t.Fatalf("telemetry must exceed the facts-only size to exercise the drop: no-telemetry=%d with=%d", len(rawNoTelemetry), withTelemetry)
	}
	// The handler's own result budget uses the same limit, so the claim
	// must still fit without telemetry; it does by construction.
	var out2, err2 bytes.Buffer
	if err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad", nil, limit)),
		&out2, &err2, getenv, fixedNow, claimDeps{disableGlobalProviders: true}); err != nil {
		t.Fatalf("second run error = %v stderr=%s", err, err2.String())
	}
	wire2 := decodeWireResult(t, out2.Bytes())
	if wire2.State != sdk.ResultComplete || len(wire2.Facts) != 3 {
		t.Fatalf("State=%q facts=%d, want complete/3 (facts survive the telemetry drop)", wire2.State, len(wire2.Facts))
	}
	if wire2.Telemetry != nil {
		t.Fatalf("Telemetry kept over budget: %+v", wire2.Telemetry)
	}
	if out2.Len() > limit+1 {
		t.Fatalf("stdout %d bytes exceeds limit %d", out2.Len(), limit)
	}
	foundWarn := false
	for _, rec := range canonicalRecords(t, err2.Bytes()) {
		if rec["event_name"] == "collector.telemetry_dropped_over_budget" {
			foundWarn = true
			if rec["severity_text"] != "WARN" {
				t.Errorf("dropped record severity = %v, want WARN", rec["severity_text"])
			}
		}
	}
	if !foundWarn {
		t.Fatalf("no dropped-over-budget WARN in stderr %q", err2.String())
	}
}

// TestRunClaimMalformedTraceContextIsRedacted proves a hostile
// trace_context fails closed at parse time and never echoes its value in
// the returned error, stdout, or stderr.
func TestRunClaimMalformedTraceContextIsRedacted(t *testing.T) {
	t.Parallel()

	const marker = "tracecontextsecretmarker"
	server := fakeRegistry(t)
	var stdout, stderr bytes.Buffer
	err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad",
			&sdk.TraceContext{Traceparent: "00-" + marker + "-00f067aa0ba902b7-01", Tracestate: marker + "=1"}, 0)),
		&stdout, &stderr, getenv, time.Now,
		claimDeps{disableGlobalProviders: true})
	if err == nil {
		t.Fatal("runClaimWithDeps(malformed trace_context) error = nil, want parse failure")
	}
	if err.Error() != "trace_context is invalid" {
		t.Fatalf("error = %q, want the bounded trace_context message", err.Error())
	}
	for name, got := range map[string]string{"stdout": stdout.String(), "stderr": stderr.String()} {
		if strings.Contains(got, marker) {
			t.Errorf("%s leaks the malformed trace_context value: %q", name, got)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on parse failure", stdout.String())
	}
}

// TestBootstrapTelemetryFailureIsRedacted proves an SDK bootstrap failure
// (here an operator-supplied OTLP protocol BootstrapCollector rejects)
// surfaces only as the bounded "bootstrap telemetry failed" error, never
// echoing the endpoint or protocol value. It cannot run in parallel
// because it mutates process env via t.Setenv.
func TestBootstrapTelemetryFailureIsRedacted(t *testing.T) {
	const endpointMarker = "otlp-endpoint-secret-marker"
	const protocolMarker = "otlp-protocol-secret-marker"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://"+endpointMarker+".example:4317")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", protocolMarker)

	server := fakeRegistry(t)
	var stdout, stderr bytes.Buffer
	err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad", nil, 0)),
		&stdout, &stderr, getenv, time.Now,
		claimDeps{disableGlobalProviders: true})
	if err == nil {
		t.Fatal("runClaimWithDeps(bad OTLP protocol) error = nil, want bootstrap failure")
	}
	if err.Error() != "bootstrap telemetry failed" {
		t.Fatalf("error = %q, want the bounded bootstrap message", err.Error())
	}
	for name, got := range map[string]string{"error": err.Error(), "stdout": stdout.String(), "stderr": stderr.String()} {
		if strings.Contains(got, endpointMarker) || strings.Contains(got, protocolMarker) {
			t.Errorf("%s leaks bootstrap configuration: %q", name, got)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on bootstrap failure", stdout.String())
	}
}

// TestLogClaimCompletedBoundsUnknownFailureClass proves logClaimCompleted
// preserves allowlisted failure classes and collapses any unknown or hostile
// failure class to "other" without leaking raw text on stderr.
func TestLogClaimCompletedBoundsUnknownFailureClass(t *testing.T) {
	t.Parallel()

	const secret = "https://user:secret-token@registry.example/boom"
	cases := []struct {
		name  string
		class string
		want  string
	}{
		{name: "allowlisted", class: collector.FailureInvalidConfig, want: collector.FailureInvalidConfig},
		{name: "untrusted", class: secret, want: "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := parseTelemetryReq(t)
			var stderr bytes.Buffer
			tracedCtx, rt, err := bootstrapTelemetry(context.Background(), &stderr, req, claimDeps{disableGlobalProviders: true})
			if err != nil {
				t.Fatalf("bootstrapTelemetry() error = %v", err)
			}
			defer shutdownRuntime(tracedCtx, rt)
			outcome := collector.ClaimOutcome{
				Result: sdk.Result{
					State:    sdk.ResultTerminal,
					Statuses: []sdk.Status{{Class: sdk.StatusFailure, FailureClass: tc.class}},
				},
			}
			logClaimCompleted(tracedCtx, rt, outcome)
			records := canonicalRecords(t, stderr.Bytes())
			last := records[len(records)-1]
			if last["failure_class"] != tc.want {
				t.Fatalf("failure_class = %v, want %q (record=%v)", last["failure_class"], tc.want, last)
			}
			if strings.Contains(stderr.String(), "secret-token") || strings.Contains(stderr.String(), "://") {
				t.Fatalf("stderr leaks untrusted failure class: %q", stderr.String())
			}
		})
	}
}

// TestCollectAndAttachReportsMarshalErrorSeparatelyFromBudget proves a
// wire-marshal failure strips telemetry and logs collector.telemetry_marshal_failed
// rather than misreporting collector.telemetry_dropped_over_budget.
func TestCollectAndAttachReportsMarshalErrorSeparatelyFromBudget(t *testing.T) {
	t.Parallel()

	req := parseTelemetryReq(t)
	var stderr bytes.Buffer
	tracedCtx, rt, err := bootstrapTelemetry(context.Background(), &stderr, req, claimDeps{disableGlobalProviders: true})
	if err != nil {
		t.Fatalf("bootstrapTelemetry() error = %v", err)
	}
	defer shutdownRuntime(tracedCtx, rt)

	// Record one metric delta so CollectTelemetry returns non-nil telemetry.
	handler := collector.Handler{Getenv: getenv, Now: time.Now, Meter: rt.Meter(""), Tracer: rt.Tracer("")}
	outcome := handler.HandleClaim(tracedCtx, req)
	// Attach an invalid cursor bound so scopecursor.MarshalResult fails.
	outcome.Cursor = &scopecursor.Update{CursorValue: strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}
	outcome = collectAndAttach(tracedCtx, rt, outcome, req, getenv)
	if outcome.Result.Telemetry != nil {
		t.Fatalf("Result.Telemetry = %+v, want nil after marshal failure", outcome.Result.Telemetry)
	}
	foundMarshalWarn := false
	for _, rec := range canonicalRecords(t, stderr.Bytes()) {
		if rec["event_name"] == "collector.telemetry_dropped_over_budget" {
			t.Fatalf("marshal error misreported as telemetry_dropped_over_budget: %v", rec)
		}
		if rec["event_name"] == "collector.telemetry_marshal_failed" {
			foundMarshalWarn = true
			if rec["severity_text"] != "WARN" {
				t.Errorf("marshal error severity = %v, want WARN", rec["severity_text"])
			}
		}
	}
	if !foundMarshalWarn {
		t.Fatalf("missing collector.telemetry_marshal_failed WARN in stderr: %q", stderr.String())
	}
}

// parseTelemetryReq parses a telemetry test request against the fake
// registry shape without serving HTTP (Handler provider is the real HTTP
// client, so callers serve it against fakeRegistry URLs only via runClaim).
func parseTelemetryReq(t *testing.T) collector.Request {
	t.Helper()
	server := fakeRegistry(t)
	req, err := collector.ParseRequest(strings.NewReader(telemetryRequestJSON(t, server.URL+"/left-pad", nil, 0)))
	if err != nil {
		t.Fatal(err)
	}
	return req
}
