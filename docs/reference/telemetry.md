# Telemetry reference

This collector runs as a short-lived `--sdk-stdio` process invoked once per claim by the Eshu extension host. Because short-lived processes cannot host a Prometheus scrape endpoint reliably, telemetry uses a hybrid OpenTelemetry model powered by `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapCollector`, wired in `cmd/collector`):

- **Metrics (`Result.Telemetry`)**: in-process OpenTelemetry counters and histograms recorded on an `sdkmetric.ManualReader`, snapshotted at claim completion under `context.WithoutCancel(ctx)` (so a canceled claim still exports its deltas), and attached to `Result.Telemetry` on `stdout` for cumulative host-side replay. `MaxResultBytes` is enforced *after* attachment against the full wire encoding, cursor included: when attaching telemetry would exceed the cap, the telemetry is dropped with one bounded canonical `WARN` (`collector.telemetry_dropped_over_budget`) so the facts survive within budget. This collector emits no paged results, so there is no separate `MaxPageBytes`.
- **Traces (optional OTLP)**: bounded spans (`package_registry.observe`, `package_registry.fetch`) correlated to incoming W3C Trace Context and flushed over OTLP (`grpc` or `http/protobuf`) when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured. Shutdown is bounded (500 ms default) and non-fatal; any `Shutdown` error is logged via `rt.Logger.Warn` and never changes the result already written.
- **Logs (`stderr`)**: canonical structured JSON records emitted via `telemetrycontract.NewLogger` (`rt.Logger` from `BootstrapCollector`) to `stderr`, keeping `stdout` strictly reserved for a single `collector.Result` JSON document (plus the additive top-level `cursor` object). The pre-existing one-line `scope_cursor` decision record remains on `stderr` for committed claims.

Any `CollectTelemetry` error is likewise logged via `rt.Logger.Warn` (`collector.telemetry_collect_failed`) with bounded fields only, and the claim result is still written without telemetry.

## Metrics (`eshu_dp_package_registry_*`)

All collector metrics share the manifest-declared prefix `eshu_dp_package_registry_` (`internal/collector/manifest.yaml` `spec.telemetry.metricsPrefix`, mirrored by `collector.MetricsPrefix`).

| Metric name | Type | Unit | Labels | Description |
| --- | --- | --- | --- | --- |
| `eshu_dp_package_registry_claims_total` | Counter | `{claim}` | `ecosystem`, `state` | Finished claims by ecosystem and result state. |
| `eshu_dp_package_registry_claim_duration_seconds` | Histogram | `s` | `ecosystem`, `state` | Whole-claim latency in seconds. Explicit buckets `0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300`. |
| `eshu_dp_package_registry_fetch_total` | Counter | `{fetch}` | `ecosystem`, `outcome` | Bounded registry metadata fetches by outcome (`success`, `not_modified`, `error`). |
| `eshu_dp_package_registry_fetch_duration_seconds` | Histogram | `s` | `ecosystem`, `outcome` | Registry fetch latency in seconds. Same explicit seconds buckets as above. |
| `eshu_dp_package_registry_fetch_bytes` | Histogram | `By` | `ecosystem`, `outcome` | Fetched metadata document size in bytes. Explicit buckets `256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304`. |
| `eshu_dp_package_registry_facts_emitted_total` | Counter | `{fact}` | `ecosystem`, `fact_kind` | Emitted facts by manifest fact kind. |
| `eshu_dp_package_registry_failures_total` | Counter | `{failure}` | `ecosystem`, `failure_class` | Failed claims by bounded failure class. |

Every seconds and bytes histogram passes `metric.WithExplicitBucketBoundaries(...)`. Every label value passes through an explicit closed-set allowlist (`ecosystem`: the thirteen canonical ecosystems; `state`: the five SDK result states; `outcome`: `success`/`not_modified`/`error`; `fact_kind`: the nine manifest kinds; `failure_class`: the collector's failure vocabulary). Anything outside its set records as `other`, so raw untrusted strings, URLs, scope IDs, and secrets never become series labels.

## Spans

Spans bracket real work; none is created post-hoc after the work finishes.

| Span name | Parent | Bounded attributes |
| --- | --- | --- |
| `package_registry.observe` | Incoming W3C parent (if present) | `state`, `fact_count`, and `failure_class` on error. |
| `package_registry.fetch` | `package_registry.observe` | `ecosystem`, `outcome`, and `failure_class` on error. |

On error both spans set `codes.Error` with the allowlisted failure class as the status description, never a raw error message, registry URL, metadata document, or credential. Resource attributes are `service.name=eshu-collector-package-registry` and `service.version` from the manifest version.

## Trace context propagation

`BootstrapCollector` extracts W3C Trace Context in priority order:

1. `request.trace_context` (`traceparent` and optional `tracestate`) on the stdin JSON request (`Request.TraceContext`, forwarded via `Request.SDKRequest()`). Malformed values fail closed at parse time without echoing the input.
2. `TRACEPARENT` and optional `TRACESTATE` process environment variables when `request.trace_context` is absent.

Extracted context parents `package_registry.observe` (and its `package_registry.fetch` child) and correlates canonical `stderr` records (`trace_id`, `span_id`) to the host span.

## Canonical `stderr` JSON log schema

Claim-serving logs are single-line JSON records from `telemetrycontract.NewLogger` on `stderr`, including `timestamp`, `severity_text`/`severity_number`, `message`, `trace_id`/`span_id` when a span context is active, `service_name`, `service_namespace`, `component`, `runtime_role`, and a closed `event_name`: `collector.claim_completed` (with `collector_kind`, `state`, `fact_count`, and allowlisted `failure_class` on failure), `collector.telemetry_collect_failed`, `collector.telemetry_marshal_failed`, `collector.telemetry_dropped_over_budget` (with `max_result_bytes`), and `collector.telemetry_shutdown_failed`. Bootstrap and request-parse failures return errors whose text never echoes the untrusted `protocol_version`, a URL, or a secret.

Committed claims (and claims that ignored an invalid `host_scope_cursor`) also emit one bounded `scope_cursor` JSON line on `stderr` with a closed `cursor_decision` (`miss`, `unchanged`, `advanced`, `held`, `ignored_invalid`, `backstop_forced`) and a closed `reason` (`no_cursor`, `unconfirmed`, `guard_mismatch`, `backstop_due`, `clock_skew`, `no_digest`, `digest_match`, `digest_changed`, `etag_not_modified`, `partial`, `degraded`, `invalid_update`, or an SDK invalid-cursor reason `not_object`, `decode_failed`, `bounds_exceeded`, `invalid_timestamp`, `invalid_metadata`); any value outside those sets collapses to `other`.

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `TRACEPARENT` | unset | Fallback W3C `traceparent` when `request.trace_context` is absent. |
| `TRACESTATE` | unset | Optional fallback W3C `tracestate` used with `TRACEPARENT`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP endpoint for span export (no-op when unset). |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc` | OTLP transport: `grpc` or `http/protobuf`. |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | Disable TLS for bare `host:port` OTLP endpoints when `true`. |

Credential environment variables named by the activation config (`bearer_token_env`, `username_env`, `password_env`) are unchanged; see [configuration](configuration.md#credentials).

## Redaction guarantees

- Credentials, registry and metadata URLs, metadata documents, cursor values, scope IDs, and untrusted `protocol_version` values are never recorded in metric labels, span attributes or status descriptions, `Result.Telemetry`, or `stderr` logs.
- Metric label values come only from the closed allowlists above; `collector.Telemetry.Validate()` additionally rejects sensitive label keys and secret-shaped values before host replay.
- `stdout` carries exactly one JSON wire result; every diagnostic goes to `stderr`.
