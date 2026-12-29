// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otelmetric "go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// MetricsPrefix is the manifest-declared prefix of every instrument this
// collector records. Keep it in sync with spec.telemetry.metricsPrefix in
// manifest.yaml.
const MetricsPrefix = "eshu_dp_package_registry_"

// ServiceName is the OTEL service.name BootstrapCollector registers.
const ServiceName = "eshu-collector-package-registry"

// Span names bracketing real work in one claim. The fetch span is a child
// of the observe span; neither is created post-hoc.
const (
	// SpanObserve brackets one whole claim (settings, fetch, parse, facts).
	SpanObserve = "package_registry.observe"
	// SpanFetch brackets the bounded registry metadata fetch.
	SpanFetch = "package_registry.fetch"
)

// Metric names under MetricsPrefix, relayed to the host in Result.Telemetry.
const (
	// MetricClaimsTotal counts finished claims by ecosystem and state.
	MetricClaimsTotal = MetricsPrefix + "claims_total"
	// MetricClaimDurationSeconds histograms whole-claim latency.
	MetricClaimDurationSeconds = MetricsPrefix + "claim_duration_seconds"
	// MetricFetchTotal counts registry fetches by ecosystem and outcome.
	MetricFetchTotal = MetricsPrefix + "fetch_total"
	// MetricFetchDurationSeconds histograms registry fetch latency.
	MetricFetchDurationSeconds = MetricsPrefix + "fetch_duration_seconds"
	// MetricFetchBytes histograms fetched metadata document sizes.
	MetricFetchBytes = MetricsPrefix + "fetch_bytes"
	// MetricFactsEmittedTotal counts emitted facts by kind.
	MetricFactsEmittedTotal = MetricsPrefix + "facts_emitted_total"
	// MetricFailuresTotal counts failed claims by bounded failure class.
	MetricFailuresTotal = MetricsPrefix + "failures_total"
)

// Explicit histogram boundaries: every seconds/bytes histogram in this
// collector passes one of these via WithExplicitBucketBoundaries so the
// host-side replay never depends on SDK default buckets.
var (
	secondsBuckets = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300}
	bytesBuckets   = []float64{256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304}
)

// Closed label allowlists. A value outside its set records as "other", so a
// hostile ecosystem, state, failure class, or fact kind string can never
// inject an unbounded or secret-bearing series label.
var (
	allowedEcosystems = map[string]struct{}{
		"npm": {}, "pypi": {}, "gomod": {}, "maven": {}, "nuget": {},
		"composer": {}, "rubygems": {}, "cargo": {}, "swift": {}, "hex": {},
		"pub": {}, "os": {}, "generic": {},
	}
	allowedStates = map[string]struct{}{
		"complete": {}, "partial": {}, "unchanged": {}, "retryable": {}, "terminal": {},
	}
	allowedFetchOutcomes = map[string]struct{}{
		"success": {}, "not_modified": {}, "error": {},
	}
	allowedFailureClasses = map[string]struct{}{}
	allowedFactKinds      = map[string]struct{}{}
)

func init() {
	for _, class := range []string{
		FailureInvalidConfig, FailureInvalidEvidence, FailureClaimDeadline,
		FailureRecordBudget, FailurePayloadBudget, FailureResultBudget,
		RegistryFailureAuthDenied, RegistryFailureNotFound, RegistryFailureRateLimited,
		RegistryFailureRetryable, RegistryFailureCanceled, RegistryFailureTerminal,
		failureClassMetadataTooLarge,
	} {
		allowedFailureClasses[class] = struct{}{}
	}
	for _, kind := range FactKinds() {
		allowedFactKinds[kind] = struct{}{}
	}
}

// boundedLabel maps value onto allowed, or "other" when it is outside the set.
func boundedLabel(value string, allowed map[string]struct{}) string {
	if _, ok := allowed[value]; ok {
		return value
	}
	return "other"
}

// boundedEcosystem maps an ecosystem string onto its closed allowlist.
func boundedEcosystem(value string) string { return boundedLabel(value, allowedEcosystems) }

// boundedState maps a result state onto its closed allowlist.
func boundedState(state sdk.ResultState) string { return boundedLabel(string(state), allowedStates) }

// boundedFetchOutcome maps a fetch outcome onto its closed allowlist.
func boundedFetchOutcome(value string) string { return boundedLabel(value, allowedFetchOutcomes) }

// BoundedFailureClass maps a failure class onto this collector's closed
// allowlist, collapsing any unknown or untrusted value to "other".
func BoundedFailureClass(value string) string { return boundedLabel(value, allowedFailureClasses) }

// boundedFactKind maps a fact kind onto the manifest's nine kinds.
func boundedFactKind(value string) string { return boundedLabel(value, allowedFactKinds) }

// telemetryRecorder holds the per-claim OTEL instruments. A nil recorder is
// a valid no-op, which keeps the zero-value Handler usable in tests that do
// not wire a meter.
type telemetryRecorder struct {
	counters map[string]otelmetric.Int64Counter
	seconds  map[string]otelmetric.Float64Histogram
	bytes    map[string]otelmetric.Int64Histogram
}

// newTelemetryRecorder builds every eshu_dp_package_registry_* instrument on
// meter. A nil meter returns a nil recorder and no error.
func newTelemetryRecorder(meter otelmetric.Meter) (*telemetryRecorder, error) {
	if meter == nil {
		return nil, nil
	}
	rec := &telemetryRecorder{
		counters: map[string]otelmetric.Int64Counter{},
		seconds:  map[string]otelmetric.Float64Histogram{},
		bytes:    map[string]otelmetric.Int64Histogram{},
	}
	for _, def := range []struct{ name, desc, unit string }{
		{MetricClaimsTotal, "Finished package-registry claims by ecosystem and state.", "{claim}"},
		{MetricFetchTotal, "Bounded package-registry metadata fetches by ecosystem and outcome.", "{fetch}"},
		{MetricFactsEmittedTotal, "Package-registry facts emitted by ecosystem and fact kind.", "{fact}"},
		{MetricFailuresTotal, "Failed package-registry claims by ecosystem and failure class.", "{failure}"},
	} {
		counter, err := meter.Int64Counter(def.name, otelmetric.WithDescription(def.desc), otelmetric.WithUnit(def.unit))
		if err != nil {
			return nil, fmt.Errorf("create counter %s: %w", def.name, err)
		}
		rec.counters[def.name] = counter
	}
	for _, def := range []struct{ name, desc string }{
		{MetricClaimDurationSeconds, "Package-registry claim latency in seconds by ecosystem and state."},
		{MetricFetchDurationSeconds, "Package-registry fetch latency in seconds by ecosystem and outcome."},
	} {
		hist, err := meter.Float64Histogram(def.name,
			otelmetric.WithDescription(def.desc), otelmetric.WithUnit("s"),
			otelmetric.WithExplicitBucketBoundaries(secondsBuckets...))
		if err != nil {
			return nil, fmt.Errorf("create histogram %s: %w", def.name, err)
		}
		rec.seconds[def.name] = hist
	}
	for _, def := range []struct{ name, desc string }{
		{MetricFetchBytes, "Fetched package-registry metadata size in bytes by ecosystem and outcome."},
	} {
		hist, err := meter.Int64Histogram(def.name,
			otelmetric.WithDescription(def.desc), otelmetric.WithUnit("By"),
			otelmetric.WithExplicitBucketBoundaries(bytesBuckets...))
		if err != nil {
			return nil, fmt.Errorf("create histogram %s: %w", def.name, err)
		}
		rec.bytes[def.name] = hist
	}
	return rec, nil
}

// recordFetch records one fetch counter, latency, and (on success) size.
// All label values pass through the closed allowlists.
func (r *telemetryRecorder) recordFetch(ctx context.Context, ecosystem, outcome string, latency time.Duration, size int) {
	if r == nil {
		return
	}
	attrs := otelmetric.WithAttributes(
		attribute.String("ecosystem", boundedEcosystem(ecosystem)),
		attribute.String("outcome", boundedFetchOutcome(outcome)),
	)
	r.counters[MetricFetchTotal].Add(ctx, 1, attrs)
	if latency >= 0 {
		r.seconds[MetricFetchDurationSeconds].Record(ctx, latency.Seconds(), attrs)
	}
	if size >= 0 {
		r.bytes[MetricFetchBytes].Record(ctx, int64(size), attrs)
	}
}

// claimObservation is the bounded summary recordClaim consumes. FailureClass
// is empty on success; Facts are counted by kind inside recordClaim.
type claimObservation struct {
	ecosystem    string
	state        sdk.ResultState
	failureClass string
	facts        []sdk.Fact
	latency      time.Duration
}

// recordClaim records the claim counter, latency, per-kind fact counters,
// and the failure counter when the claim carries a failure class.
func (r *telemetryRecorder) recordClaim(ctx context.Context, obs claimObservation) {
	if r == nil {
		return
	}
	eco := boundedEcosystem(obs.ecosystem)
	claimAttrs := otelmetric.WithAttributes(
		attribute.String("ecosystem", eco),
		attribute.String("state", boundedState(obs.state)),
	)
	r.counters[MetricClaimsTotal].Add(ctx, 1, claimAttrs)
	if obs.latency >= 0 {
		r.seconds[MetricClaimDurationSeconds].Record(ctx, obs.latency.Seconds(), claimAttrs)
	}
	byKind := map[string]int64{}
	for _, fact := range obs.facts {
		byKind[boundedFactKind(fact.Kind)]++
	}
	for kind, count := range byKind {
		r.counters[MetricFactsEmittedTotal].Add(ctx, count, otelmetric.WithAttributes(
			attribute.String("ecosystem", eco),
			attribute.String("fact_kind", kind),
		))
	}
	if obs.failureClass != "" {
		r.counters[MetricFailuresTotal].Add(ctx, 1, otelmetric.WithAttributes(
			attribute.String("ecosystem", eco),
			attribute.String("failure_class", BoundedFailureClass(obs.failureClass)),
		))
	}
}

// startSpan starts name on the handler tracer, or returns the context's
// ambient non-recording span when no tracer is wired.
func (h Handler) startSpan(ctx context.Context, name string) (context.Context, trace.Span) {
	if h.Tracer == nil {
		return ctx, trace.SpanFromContext(ctx)
	}
	return h.Tracer.Start(ctx, name)
}

// finishSpan sets bounded state/fact attributes and status, then ends the
// span. The status description is the allowlisted failure class only, never
// a raw error string, URL, or secret.
func finishSpan(span trace.Span, state sdk.ResultState, factCount int, failureClass string) {
	span.SetAttributes(
		attribute.String("state", boundedState(state)),
		attribute.Int("fact_count", factCount),
	)
	if failureClass != "" {
		bounded := BoundedFailureClass(failureClass)
		span.SetAttributes(attribute.String("failure_class", bounded))
		span.SetStatus(codes.Error, bounded)
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End()
}

// resultFailureClass returns the first status failure class on result.
func resultFailureClass(result sdk.Result) string {
	for _, status := range result.Statuses {
		if status.FailureClass != "" {
			return status.FailureClass
		}
	}
	return ""
}

// AttachTelemetry attaches telemetry to result and then enforces
// maxBytes (the claim's MaxResultBytes; this collector has no paged results,
// so there is no separate MaxPageBytes) against the full wire encoding,
// cursor included. When attaching pushes the encoding over the cap, the
// telemetry is dropped so the facts survive within budget and dropped is true.
// When marshaling the wire result fails, telemetry is stripped, dropped is
// false, and a bounded error is returned so the caller can log a distinct
// marshal failure event instead of misreporting a result-budget drop. A
// non-positive maxBytes disables the size check.
func AttachTelemetry(result sdk.Result, cursor *scopecursor.Update, telemetry *sdk.Telemetry, maxBytes int) (sdk.Result, bool, error) {
	if telemetry == nil {
		return result, false, nil
	}
	result.Telemetry = telemetry
	if maxBytes <= 0 {
		return result, false, nil
	}
	raw, err := scopecursor.MarshalResult(result, cursor)
	if err != nil {
		result.Telemetry = nil
		return result, false, errors.New("marshal result with telemetry failed")
	}
	if len(raw) > maxBytes {
		result.Telemetry = nil
		return result, true, nil
	}
	return result, false, nil
}

// ResultByteLimit resolves the MaxResultBytes a claim's settings enforce.
// A config the handler will reject anyway falls back to the default limit,
// because the terminal result it produces is small.
func ResultByteLimit(request Request, getenv func(string) string) int {
	settings, err := ParseSettings(request.Config, request.Claim.InstanceID, getenv)
	if err != nil {
		return DefaultResourceUse().MaxResultBytes
	}
	return settings.Limits.MaxResultBytes
}
