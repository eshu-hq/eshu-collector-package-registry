// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// errMeter fails every instrument creation, proving recorder construction
// errors are surfaced by newTelemetryRecorder and tolerated by Handler.
type errMeter struct{ otelmetric.Meter }

func (errMeter) Int64Counter(string, ...otelmetric.Int64CounterOption) (otelmetric.Int64Counter, error) {
	return nil, errors.New("instrument failed")
}

// telemetryProvider is a stub registry provider serving one npm packument.
type telemetryProvider struct {
	err error
}

func (p telemetryProvider) FetchMetadata(context.Context, FetchTarget) (MetadataDocument, error) {
	if p.err != nil {
		return MetadataDocument{}, p.err
	}
	return MetadataDocument{
		Body:       []byte(`{"name":"left-pad","versions":{"1.3.0":{"dist":{"tarball":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}}`),
		ETag:       `"v1"`,
		ObservedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}, nil
}

// telemetryRequest builds a valid single-target npm request for Handler tests.
func telemetryRequest() Request {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim: sdk.Claim{
			ComponentID: ComponentID, InstanceID: "package-registry-qa",
			CollectorKind: CollectorKind, SourceSystem: SourceSystem,
			Scope:       sdk.Scope{ID: "npm://registry.npmjs.org/left-pad", Kind: "package_registry"},
			SourceRunID: "run-1", GenerationID: "generation-1", WorkItemID: "work-1",
			FencingToken: "7", Attempt: 1, Deadline: now.Add(time.Hour),
			ConfigHandle: "component-config:package-registry",
		},
		Contract: Contract(),
		Config: map[string]any{
			"targets": []any{map[string]any{
				"provider": "npm", "ecosystem": "npm", "registry": "https://registry.npmjs.org",
				"scope_id": "npm://registry.npmjs.org/left-pad", "packages": []any{"left-pad"},
				"metadata_url": "https://registry.npmjs.org/left-pad",
			}},
		},
	}
}

// collectTelemetry reads one ManualReader snapshot into metric name sets.
func collectTelemetry(t *testing.T, reader *sdkmetric.ManualReader) (map[string]float64, map[string]metricdata.Histogram[float64], map[string]metricdata.Histogram[int64]) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	counters := map[string]float64{}
	secHist := map[string]metricdata.Histogram[float64]{}
	byteHist := map[string]metricdata.Histogram[int64]{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range d.DataPoints {
					counters[m.Name] += float64(dp.Value)
					for _, kv := range dp.Attributes.ToSlice() {
						if strings.Contains(kv.Value.AsString(), "secret") || strings.Contains(kv.Value.AsString(), "://") {
							t.Errorf("metric %s label %s leaks %q", m.Name, kv.Key, kv.Value.AsString())
						}
					}
				}
			case metricdata.Histogram[float64]:
				for _, dp := range d.DataPoints {
					secHist[m.Name] = metricdata.Histogram[float64]{DataPoints: append(secHist[m.Name].DataPoints, dp)}
				}
			case metricdata.Histogram[int64]:
				for _, dp := range d.DataPoints {
					byteHist[m.Name] = metricdata.Histogram[int64]{DataPoints: append(byteHist[m.Name].DataPoints, dp)}
				}
			}
		}
	}
	return counters, secHist, byteHist
}

// TestHandlerRecordsLiveTelemetryAndSpans proves a claim brackets real work
// in package_registry.observe/.fetch spans and records bounded
// eshu_dp_package_registry_* instruments with explicit bucket boundaries.
func TestHandlerRecordsLiveTelemetryAndSpans(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider()
	tp.RegisterSpanProcessor(recorder)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	handler := Handler{
		Now: func() time.Time {
			now = now.Add(10 * time.Millisecond)
			return now
		},
		Provider: telemetryProvider{},
		Meter:    mp.Meter("test"),
		Tracer:   tp.Tracer("test"),
	}
	outcome := handler.HandleClaim(context.Background(), telemetryRequest())
	if outcome.Result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete (statuses=%+v)", outcome.Result.State, outcome.Result.Statuses)
	}
	if err := tp.Shutdown(context.Background()); err != nil {
		t.Fatalf("TracerProvider.Shutdown() error = %v", err)
	}
	spans := recorder.Ended()
	byName := map[string]sdktrace.ReadOnlySpan{}
	for _, sp := range spans {
		byName[sp.Name()] = sp
		if !sp.EndTime().After(sp.StartTime()) {
			t.Errorf("span %s has non-positive duration %v", sp.Name(), sp.EndTime().Sub(sp.StartTime()))
		}
	}
	for _, name := range []string{SpanObserve, SpanFetch} {
		sp, ok := byName[name]
		if !ok {
			t.Fatalf("missing span %q in %v", name, byName)
		}
		if name == SpanFetch && sp.Parent().SpanID() != byName[SpanObserve].SpanContext().SpanID() {
			t.Errorf("fetch span parent is not the observe span")
		}
	}
	counters, secHist, byteHist := collectTelemetry(t, reader)
	for _, want := range []string{MetricClaimsTotal, MetricFetchTotal, MetricFactsEmittedTotal} {
		if counters[want] <= 0 {
			t.Errorf("counter %s = %v, want > 0 (counters=%v)", want, counters[want], counters)
		}
		if !strings.HasPrefix(want, MetricsPrefix) {
			t.Errorf("metric %s lacks prefix %s", want, MetricsPrefix)
		}
	}
	claimHist, ok := secHist[MetricClaimDurationSeconds]
	if !ok || len(claimHist.DataPoints) == 0 {
		t.Fatalf("missing %s histogram", MetricClaimDurationSeconds)
	}
	if got := claimHist.DataPoints[0].Bounds; !slices.Equal(got, secondsBuckets) {
		t.Errorf("claim duration bounds = %v, want %v", got, secondsBuckets)
	}
	fetchBytes, ok := byteHist[MetricFetchBytes]
	if !ok || len(fetchBytes.DataPoints) == 0 {
		t.Fatalf("missing %s histogram", MetricFetchBytes)
	}
	if got := fetchBytes.DataPoints[0].Bounds; !slices.Equal(got, bytesBuckets) {
		t.Errorf("fetch bytes bounds = %v, want %v", got, bytesBuckets)
	}
	fetchDur, ok := secHist[MetricFetchDurationSeconds]
	if !ok || len(fetchDur.DataPoints) == 0 {
		t.Fatalf("missing %s histogram", MetricFetchDurationSeconds)
	}
	if got := fetchDur.DataPoints[0].Bounds; !slices.Equal(got, secondsBuckets) {
		t.Errorf("fetch duration bounds = %v, want %v", got, secondsBuckets)
	}
}

// TestHandlerTelemetryFailureSpanAndMetrics proves a fetch failure sets
// codes.Error with a bounded class and records failures_total.
func TestHandlerTelemetryFailureSpanAndMetrics(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider()
	tp.RegisterSpanProcessor(recorder)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	handler := Handler{
		Now:      func() time.Time { return now },
		Provider: telemetryProvider{err: RegistryFailure{Class: RegistryFailureRetryable, Operation: "fetch_metadata", StatusCode: 500}},
		Meter:    mp.Meter("test"),
		Tracer:   tp.Tracer("test"),
	}
	outcome := handler.HandleClaim(context.Background(), telemetryRequest())
	if outcome.Result.State != sdk.ResultRetryable {
		t.Fatalf("State = %q, want retryable", outcome.Result.State)
	}
	if err := tp.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	foundError := false
	for _, sp := range recorder.Ended() {
		if sp.Status().Code.String() == "Error" {
			foundError = true
			if strings.Contains(sp.Status().Description, "://") || strings.Contains(sp.Status().Description, "secret") {
				t.Errorf("span status leaks %q", sp.Status().Description)
			}
		}
	}
	if !foundError {
		t.Fatal("no span carried Error status on fetch failure")
	}
	counters, _, _ := collectTelemetry(t, reader)
	if counters[MetricFailuresTotal] <= 0 {
		t.Errorf("counter %s = %v, want > 0", MetricFailuresTotal, counters[MetricFailuresTotal])
	}
	if counters[MetricFetchTotal] <= 0 {
		t.Errorf("counter %s = %v, want > 0 on error fetch", MetricFetchTotal, counters[MetricFetchTotal])
	}
}

// blockingTooLargeProvider waits for its context to end, then reports an
// oversize document. The deadline case must win over the oversize class.
type blockingTooLargeProvider struct{}

func (blockingTooLargeProvider) FetchMetadata(ctx context.Context, _ FetchTarget) (MetadataDocument, error) {
	<-ctx.Done()
	return MetadataDocument{}, newMetadataTooLargeError(1024)
}

// TestFetchSpanFailureClassPrecedence proves fetchDocument resolves the span
// failure class in order: claim deadline beats metadata-too-large beats the
// generic classifyFailure fallback, and only the bounded class reaches the span.
func TestFetchSpanFailureClassPrecedence(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		provider MetadataProvider
		ctx      func() (context.Context, context.CancelFunc)
		want     string
	}{
		{
			name:     "deadline beats too large",
			provider: blockingTooLargeProvider{},
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeoutCause(context.Background(), 10*time.Millisecond, errClaimDeadline)
			},
			want: FailureClaimDeadline,
		},
		{
			name:     "too large",
			provider: telemetryProvider{err: newMetadataTooLargeError(1024)},
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithCancel(context.Background())
			},
			want: failureClassMetadataTooLarge,
		},
		{
			name:     "generic fallback",
			provider: telemetryProvider{err: errors.New("boom https://secret.example")},
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithCancel(context.Background())
			},
			want: RegistryFailureTerminal,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			recorder := tracetest.NewSpanRecorder()
			tp := sdktrace.NewTracerProvider()
			tp.RegisterSpanProcessor(recorder)
			handler := Handler{Provider: tc.provider, Tracer: tp.Tracer("test")}
			ctx, cancel := tc.ctx()
			defer cancel()
			cur := &claimCursor{ecosystem: "npm"}
			if _, err := handler.fetchDocument(ctx, cur, FetchTarget{}); err == nil {
				t.Fatal("fetchDocument() error = nil, want provider failure")
			}
			if err := tp.Shutdown(context.Background()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
			got := ""
			for _, sp := range recorder.Ended() {
				if sp.Name() != SpanFetch {
					continue
				}
				if sp.Status().Description != tc.want {
					t.Errorf("span status = %q, want %q", sp.Status().Description, tc.want)
				}
				for _, kv := range sp.Attributes() {
					if string(kv.Key) == "failure_class" {
						got = kv.Value.AsString()
					}
					if strings.Contains(kv.Value.AsString(), "secret") {
						t.Errorf("span attribute %s leaks %q", kv.Key, kv.Value.AsString())
					}
				}
			}
			if got != tc.want {
				t.Fatalf("fetch span failure_class = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestTelemetryRecorderNilAndErrorMeters proves nil meters disable metrics
// and failing meters surface an error the Handler tolerates.
func TestTelemetryRecorderNilAndErrorMeters(t *testing.T) {
	t.Parallel()

	if rec, err := newTelemetryRecorder(nil); rec != nil || err != nil {
		t.Fatalf("newTelemetryRecorder(nil) = (%v, %v), want (nil, nil)", rec, err)
	}
	if _, err := newTelemetryRecorder(errMeter{}); err == nil {
		t.Fatal("newTelemetryRecorder(errMeter) error = nil, want failure")
	}
	var nilRec *telemetryRecorder
	nilRec.recordFetch(context.Background(), "npm", "success", time.Second, 10)
	nilRec.recordClaim(context.Background(), claimObservation{})

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	handler := Handler{
		Now:      func() time.Time { return now },
		Provider: telemetryProvider{},
		Meter:    errMeter{},
	}
	if got := handler.HandleClaim(context.Background(), telemetryRequest()); got.Result.State != sdk.ResultComplete {
		t.Fatalf("Handler with failing meter State = %q, want complete", got.Result.State)
	}
	// A nil tracer must also keep the zero-value Handler usable.
	plain := Handler{Now: func() time.Time { return now }, Provider: telemetryProvider{}}
	if got := plain.HandleClaim(context.Background(), telemetryRequest()); got.Result.State != sdk.ResultComplete {
		t.Fatalf("Handler without telemetry State = %q, want complete", got.Result.State)
	}
}

// TestBoundedLabelsRejectUntrustedValues proves every label mapper falls
// back to "other" for values outside its closed allowlist.
func TestBoundedLabelsRejectUntrustedValues(t *testing.T) {
	t.Parallel()

	if got := boundedEcosystem("npm"); got != "npm" {
		t.Errorf("boundedEcosystem(npm) = %q", got)
	}
	for _, raw := range []string{"https://secret.example", "", "NPM", "unknown-ecosystem"} {
		if got := boundedEcosystem(raw); got != "other" {
			t.Errorf("boundedEcosystem(%q) = %q, want other", raw, got)
		}
	}
	if got := boundedState(sdk.ResultComplete); got != "complete" {
		t.Errorf("boundedState(complete) = %q", got)
	}
	if got := boundedState(sdk.ResultState("bogus-secret")); got != "other" {
		t.Errorf("boundedState(bogus) = %q, want other", got)
	}
	if got := BoundedFailureClass(FailureInvalidConfig); got != FailureInvalidConfig {
		t.Errorf("BoundedFailureClass(invalid_config) = %q", got)
	}
	if got := BoundedFailureClass("secret-token-value"); got != "other" {
		t.Errorf("BoundedFailureClass(secret) = %q, want other", got)
	}
	if got := boundedFactKind(FactKindPackage); got != FactKindPackage {
		t.Errorf("boundedFactKind(package) = %q", got)
	}
	if got := boundedFactKind("evil.kind"); got != "other" {
		t.Errorf("boundedFactKind(evil) = %q, want other", got)
	}
	if got := boundedFetchOutcome("success"); got != "success" {
		t.Errorf("boundedFetchOutcome(success) = %q", got)
	}
	if got := boundedFetchOutcome("weird"); got != "other" {
		t.Errorf("boundedFetchOutcome(weird) = %q, want other", got)
	}
}

// TestAttachTelemetryEnforcesMaxResultBytesAfterAttach proves telemetry is
// dropped (facts survive) when attaching it pushes the wire encoding over
// MaxResultBytes, kept when it fits, and returns dropped=false with a bounded
// error when wire marshaling fails.
func TestAttachTelemetryEnforcesMaxResultBytesAfterAttach(t *testing.T) {
	t.Parallel()

	result := completeResult(telemetryRequest().Claim, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), nil, 0, "hint", 0)
	telemetry := &sdk.Telemetry{Counters: []sdk.CounterDelta{{Name: MetricClaimsTotal, Value: 1, Labels: map[string]string{"state": "complete"}}}}
	fitted, dropped, err := AttachTelemetry(result, nil, telemetry, 1<<20)
	if err != nil || dropped || fitted.Telemetry == nil {
		t.Fatalf("AttachTelemetry(fits) dropped=%v err=%v telemetry=%v, want kept", dropped, err, fitted.Telemetry)
	}
	raw, err := json.Marshal(fitted)
	if err != nil {
		t.Fatal(err)
	}
	over, dropped, err := AttachTelemetry(result, nil, telemetry, len(raw)-1)
	if err != nil || !dropped || over.Telemetry != nil {
		t.Fatalf("AttachTelemetry(over) dropped=%v err=%v telemetry=%v, want dropped without error", dropped, err, over.Telemetry)
	}
	if over.State != result.State {
		t.Fatalf("dropped-telemetry result State = %q, want %q (facts survive)", over.State, result.State)
	}
	// Nil telemetry and non-positive limits are no-ops.
	if got, dropped, err := AttachTelemetry(result, nil, nil, 10); err != nil || dropped || got.Telemetry != nil {
		t.Fatalf("AttachTelemetry(nil) dropped=%v err=%v, want false/nil", dropped, err)
	}
	if got, dropped, err := AttachTelemetry(result, nil, telemetry, 0); err != nil || dropped || got.Telemetry == nil {
		t.Fatalf("AttachTelemetry(no limit) dropped=%v err=%v, want kept", dropped, err)
	}
	// A cursor participates in the encoded size.
	cursor := &scopecursor.Update{CursorValue: "digest"}
	if _, dropped, err := AttachTelemetry(result, cursor, telemetry, 10); err != nil || !dropped {
		t.Fatalf("AttachTelemetry(tiny limit with cursor) dropped=%v err=%v, want true/nil", dropped, err)
	}
	// Marshal error strips telemetry and reports err != nil with dropped=false.
	badCursor := &scopecursor.Update{CursorValue: "secret-" + strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)}
	got, dropped, err := AttachTelemetry(result, badCursor, telemetry, 1<<20)
	if err == nil || dropped || got.Telemetry != nil {
		t.Fatalf("AttachTelemetry(invalid cursor) dropped=%v err=%v telemetry=%v, want false/err/nil", dropped, err, got.Telemetry)
	}
	if strings.Contains(err.Error(), "secret-") {
		t.Fatalf("marshal error leaks cursor value: %q", err.Error())
	}
	retryable := result
	retryable.State = sdk.ResultRetryable
	if got, dropped, err := AttachTelemetry(retryable, cursor, telemetry, 1<<20); err == nil || dropped || got.Telemetry != nil {
		t.Fatalf("AttachTelemetry(retryable+cursor) dropped=%v err=%v telemetry=%v, want false/err/nil", dropped, err, got.Telemetry)
	}
}

// TestResultByteLimit proves the configured limit wins and bad config
// falls back to the default without failing.
func TestResultByteLimit(t *testing.T) {
	t.Parallel()

	req := telemetryRequest()
	req.Config["limits"] = map[string]any{"maxResultBytes": float64(12345)}
	if got := ResultByteLimit(req, func(string) string { return "" }); got != 12345 {
		t.Fatalf("ResultByteLimit(configured) = %d, want 12345", got)
	}
	bad := telemetryRequest()
	bad.Config = map[string]any{"bogus": true}
	if got := ResultByteLimit(bad, func(string) string { return "" }); got != DefaultResourceUse().MaxResultBytes {
		t.Fatalf("ResultByteLimit(bad config) = %d, want default %d", got, DefaultResourceUse().MaxResultBytes)
	}
}

// TestSDKRequestCarriesTraceContext proves the SDK view forwards W3C context.
func TestSDKRequestCarriesTraceContext(t *testing.T) {
	t.Parallel()

	req := telemetryRequest()
	req.TraceContext = &sdk.TraceContext{Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", Tracestate: "eshu=1"}
	sdkReq := req.SDKRequest()
	if sdkReq.TraceContext == nil || sdkReq.TraceContext.Traceparent != req.TraceContext.Traceparent {
		t.Fatalf("SDKRequest().TraceContext = %+v, want forwarded", sdkReq.TraceContext)
	}
	var _ trace.Tracer = nil
}
