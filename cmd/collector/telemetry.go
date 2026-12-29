// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"io"
	"log/slog"

	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	collector "github.com/eshu-hq/eshu-collector-package-registry/internal/collector"
)

// claimDeps carries test-only telemetry seams for runClaimWithDeps. The
// zero value is production behavior.
type claimDeps struct {
	disableGlobalProviders bool
	spanProcessor          sdktrace.SpanProcessor
}

// bootstrapTelemetry starts the canonical collector runtime for one claim:
// W3C extraction from req.TraceContext (TRACEPARENT/TRACESTATE env fallback
// inside BootstrapCollector), in-process metrics for Result.Telemetry,
// bounded OTLP span export, and rt.Logger canonical JSON on stderr.
func bootstrapTelemetry(ctx context.Context, stderr io.Writer, request collector.Request, deps claimDeps) (context.Context, *sdkotel.CollectorRuntime, error) {
	tracedCtx, rt, err := sdkotel.BootstrapCollector(ctx, sdkotel.CollectorConfig{
		ServiceName:            collector.ServiceName,
		ServiceVersion:         collector.Version,
		Component:              "collector",
		RuntimeRole:            "collector",
		LogWriter:              stderr,
		DisableGlobalProviders: deps.disableGlobalProviders,
	}, request.SDKRequest())
	if err != nil {
		return ctx, nil, err
	}
	if deps.spanProcessor != nil && rt.TracerProvider != nil {
		rt.TracerProvider.RegisterSpanProcessor(deps.spanProcessor)
	}
	return tracedCtx, rt, nil
}

// collectAndAttach snapshots the in-process metric deltas and attaches them
// to the outcome result, enforcing MaxResultBytes after attachment. It
// collects under context.WithoutCancel(ctx) so a canceled claim context
// still exports the deltas it already recorded. Any CollectTelemetry error
// is logged via rt.Logger.Warn with bounded fields only (never a raw error
// string, URL, or secret).
func collectAndAttach(ctx context.Context, rt *sdkotel.CollectorRuntime, outcome collector.ClaimOutcome, request collector.Request, getenv func(string) string) collector.ClaimOutcome {
	collectCtx := context.WithoutCancel(ctx)
	telemetry, err := rt.CollectTelemetry(collectCtx)
	if err != nil {
		rt.Logger.WarnContext(collectCtx, "collect telemetry delta failed",
			telemetrycontract.EventAttr("collector.telemetry_collect_failed"),
			slog.String(telemetrycontract.LogKeyCollectorKind, collector.CollectorKind),
		)
		return outcome
	}
	limit := collector.ResultByteLimit(request, getenv)
	result, dropped, marshalErr := collector.AttachTelemetry(outcome.Result, outcome.Cursor, telemetry, limit)
	outcome.Result = result
	if marshalErr != nil {
		rt.Logger.WarnContext(collectCtx, "telemetry marshal failed",
			telemetrycontract.EventAttr("collector.telemetry_marshal_failed"),
			slog.String(telemetrycontract.LogKeyCollectorKind, collector.CollectorKind),
		)
	} else if dropped {
		rt.Logger.WarnContext(collectCtx, "telemetry dropped over result budget",
			telemetrycontract.EventAttr("collector.telemetry_dropped_over_budget"),
			slog.String(telemetrycontract.LogKeyCollectorKind, collector.CollectorKind),
			slog.Int("max_result_bytes", limit),
		)
	}
	return outcome
}

// logClaimCompleted emits one canonical stderr JSON record for the finished
// claim via rt.Logger (telemetrycontract.NewLogger). It carries the bounded
// result state and fact count only, never a URL, cursor value, or credential.
func logClaimCompleted(ctx context.Context, rt *sdkotel.CollectorRuntime, outcome collector.ClaimOutcome) {
	attrs := []any{
		telemetrycontract.EventAttr("collector.claim_completed"),
		telemetrycontract.PhaseAttr(telemetrycontract.PhaseEmission),
		slog.String(telemetrycontract.LogKeyCollectorKind, collector.CollectorKind),
		slog.String("state", string(outcome.Result.State)),
		slog.Int("fact_count", len(outcome.Result.Facts)),
	}
	for _, status := range outcome.Result.Statuses {
		if status.FailureClass != "" {
			attrs = append(attrs, telemetrycontract.FailureClassAttr(collector.BoundedFailureClass(status.FailureClass)))
			break
		}
	}
	rt.Logger.InfoContext(ctx, "collector claim completed", attrs...)
}

// shutdownRuntime flushes bounded OTLP span export under
// context.WithoutCancel(ctx), so a canceled claim context cannot abort the
// flush, and logs any Shutdown error via rt.Logger.Warn with bounded fields
// only. Shutdown failure never changes the claim outcome already written to
// stdout.
func shutdownRuntime(ctx context.Context, rt *sdkotel.CollectorRuntime) {
	shutdownCtx := context.WithoutCancel(ctx)
	if err := rt.Shutdown(shutdownCtx); err != nil {
		rt.Logger.WarnContext(shutdownCtx, "telemetry shutdown failed",
			telemetrycontract.EventAttr("collector.telemetry_shutdown_failed"),
			slog.String(telemetrycontract.LogKeyCollectorKind, collector.CollectorKind),
		)
	}
}
