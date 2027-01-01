# Repository instructions

This repository contains `eshu-collector-package-registry`, a standalone Eshu component-extension collector that reads bounded package-registry metadata (one metadata document per claim) and emits the nine `package_registry.*` facts over `collector-sdk/v1alpha1`.

## Architecture and dependency boundaries

- Keep this module strictly standalone. `go.mod` must have zero `replace` directives and may depend only on published `github.com/eshu-hq/eshu-sdk/*` modules (`collector`, `factschema`, `otel`, `runtimecontract`), `go.opentelemetry.io/otel`, `gopkg.in/yaml.v3`, and the Go standard library.
- Never import Eshu core, another collector repository, or any Postgres, graph, queue, or lease package. `internal/collector/boundary_test.go` enforces both import and `go.mod` boundaries.
- Use `github.com/eshu-hq/eshu-sdk/collector/scopecursor` for the host scope-cursor wire contract. Do not re-vendor a local copy.
- Core owns admission, claims, commits, and cursor persistence. This binary reads one request on `stdin`, writes one wire result on `stdout`, and logs to `stderr`.

## Protocol, telemetry, and redaction invariants

- `stdout` must contain exactly one JSON wire result (`collector.Result` plus the optional additive `cursor`). Never write logs or diagnostics to `stdout`.
- Wire telemetry through `eshu-sdk/otel` `BootstrapCollector` in `cmd/collector`: `eshu_dp_package_registry_*` metrics relayed in `Result.Telemetry`, `package_registry.observe`/`package_registry.fetch` spans joining host W3C `traceparent` (`req.TraceContext`, then `TRACEPARENT`/`TRACESTATE` env), and canonical `telemetrycontract.NewLogger` (`rt.Logger`) JSON on `stderr`.
- Collect telemetry under `context.WithoutCancel(ctx)`, log `CollectTelemetry`/`Shutdown` errors via `rt.Logger.Warn`, and enforce `MaxResultBytes` after attaching `Result.Telemetry` (drop telemetry with a bounded `WARN` when it would exceed the cap so facts survive).
- Keep metric labels inside the explicit closed-set allowlists in `internal/collector/telemetry.go`, pass `WithExplicitBucketBoundaries` on every seconds/bytes histogram, bracket real work inside spans, and set `codes.Error` with bounded classes only.
- Never leak credentials, registry or metadata URLs, metadata documents, cursor values, or untrusted `protocol_version` values into facts, telemetry, spans, logs, or error text.

## Manifest and documentation parity

- Keep `manifest.yaml` (`telemetry.metricsPrefix: eshu_dp_package_registry_`, lowercase `@sha256:<64-hex>` artifact digest), `internal/collector/contract.go` (`Version` and `ComponentID`), `internal/collector/telemetry.go` (`MetricsPrefix`), `docs/reference/facts.md`, and `docs/reference/telemetry.md` synchronized whenever fact kinds, versions, or telemetry contracts change.
- Keep the root `packageregistry` embed (`manifest_embed.go`) as the only `go:embed` of `manifest.yaml`; `internal/collector` re-exports those bytes.
- Every non-test Go package must include a `doc.go` package comment.

## Code quality and verification

- Every `.go` file must start with the MIT SPDX header and stay at or under 500 lines.
- Do not add linter or formatter exclusions to `.golangci.yml`.
- Do not lower the coverage floor (`93.1` in both `Makefile` `COVERAGE_FLOOR` and `.github/workflows/ci.yml` `coverage-floor`; keep them equal).
- Run `make ci` before pushing.
- Never include attribution notices or automated-tool trailers in commits, code comments, or documentation.
