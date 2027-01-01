# Architecture

## Place in Eshu

Eshu is the core system. This repo is one collector: a small helper
process that reads one package feed (one bounded metadata document per claim) and returns facts. Eshu's
component host starts it per claim, sends one bounded
`collector-sdk/v1alpha1` request on stdin, and reads one result from
stdout (`collector --sdk-stdio`). The host validates and commits;
this program stores nothing and holds no database, graph, queue, or
lease handle. The picture is in
[diagrams](../diagrams/README.md#system-context), and the per-claim
flow is the [claim lifecycle](../diagrams/README.md#claim-lifecycle).

The component is `dev.eshu.collector.package-registry`, version
`0.3.1`, collector kind `package_registry`. It declares Eshu core
`>=0.1.1 <0.2.0` and speaks `collector-sdk/v1alpha1` over the process
adapter.

## Components in this repo

- The binary under `cmd/` is the process adapter entry point. It also
  seeds itself into a component folder (`collector seed`). For each claim,
  `cmd/collector` calls `Handler.HandleClaim` to obtain the SDK result,
  the optional top-level `cursor` update, and the closed stderr
  `scope_cursor` decision (`miss`, `unchanged`, `advanced`,
  `ignored_invalid`, or `backstop_forced`; `held` is never emitted).
- The collector package under `internal/collector/` holds config
  parsing, the provider client, fact building, failure classification,
  and host scope cursor planning. `Handler.Handle` delegates to
  `Handler.HandleClaim` (still evaluating any injected
  `host_scope_cursor` in `request.Config`) and returns only `sdk.Result`,
  discarding the cursor update and stderr decision metadata. Committed
  `partial` and degraded `complete` claims (plus empty-digest and
  invalid-update fallbacks) clear `generation.freshness_hint` and emit
  the explicit `package-registry-unconfirmed` sentinel advance
  (`hold: false`, empty `etag` and `metadata`) so core overwrites any
  prior `ETag` and metadata; `retryable` and `terminal` claims never emit
  `"cursor"` and log only their failure line on stderr unless an injected
  cursor was `ignored_invalid`. The repo root holds the `packageregistry`
  embed package for `manifest.yaml`.
- `github.com/eshu-hq/eshu-sdk/collector/scopecursor` is the canonical
  wire helper package for extracting `host_scope_cursor`, validating
  cursor updates, encoding results, and logging closed stderr cursor
  decisions.
- `manifest.yaml` is embedded into the binary and declares identity,
  the fact list, and the core range. It carries a lowercase
  `@sha256:<64-hex>` GHCR reference (pinned to the published release
  digest after tagging, with deploy-time overrides via
  `collector seed --image-ref`; see
  [seed and enable](../guides/README.md#seed-and-enable)).
- Boundary tests fail the build if this repo ever imports Eshu core
  internals or another collector.

## Stack

Go, the collector SDK, and the exact module pins are listed in the
[configuration reference](../reference/configuration.md) under its
versions section. `go.mod` is the version of record; please don't
substitute another SDK line.

## Boundaries

What it never does, and the deliberate limits, are covered in
[concepts](../concepts/README.md). Facts it can emit are in the
[facts reference](../reference/facts.md).
