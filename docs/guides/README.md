# Guides

Operational guides for `eshu-collector-package-registry`: seeding, operating,
troubleshooting, and releasing.

## Seed and enable

The published image holds one static binary that installs itself with no shell:

```bash
collector seed --dest /component [--image-ref ghcr.io/eshu-hq/eshu-collector-package-registry@sha256:<digest>]
```

That writes `/component/collector` (mode `0755`) and `/component/manifest.yaml`.
`--image-ref REF` (or `COLLECTOR_IMAGE_REF`; the flag wins) stamps the deployed
digest-pinned reference into the manifest's artifact entry. The committed
manifest carries a lowercase `@sha256:<64-hex>` GHCR reference (either the
pre-tag placeholder before release or the post-tag pinned release digest for
registry publication); deployments may always stamp the exact pulled digest at
seed time.
`scripts/pin-digest.sh <repo:tag>` prints `repo@sha256:...` for a
pushed image without editing files.

Before enabling an activation, record the 9 producer grants from
[grant.example.json](../../grant.example.json) (component ID
`dev.eshu.collector.package-registry`), then enable one activation per scope
from [config.example.yaml](../../config.example.yaml). If replacing Eshu's
built-in collector, complete the identity checks in the
[configuration reference](../reference/configuration.md) first so stored facts
are not re-keyed.

### Upgrading from 0.3.0

`0.3.1` normalizes the component identity from
`dev.eshu.collector.package_registry` to `dev.eshu.collector.package-registry`.
Because producer grants are bound to the exact component ID and version, record
the nine grants again under `dev.eshu.collector.package-registry` at `0.3.1`
(see [grant.example.json](../../grant.example.json)), update activation
`componentId`/`componentVersion` and allowlist entries, and revoke the prior
`dev.eshu.collector.package_registry` grants. Existing facts stored under the
old identity are not re-keyed.

## Operate

The extension host surfaces the claim failure class (`registry_rate_limited`,
`invalid_config`, `claim_deadline_exceeded`, and so on) on the work item and
replays the `eshu_dp_package_registry_*` metric deltas each result carries in
`Result.Telemetry` (see [telemetry](../reference/telemetry.md)). For local runs
and tests, the collector writes canonical JSON log records to stderr via
`rt.Logger`, plus one `scope_cursor` decision line on committed claims
(`complete`, `partial`, `unchanged`) or when an injected cursor was malformed
(`ignored_invalid`). The host's process runner drops stderr text.

### Host scope cursor

From `0.3.0`, the collector uses `config.host_scope_cursor` and returns an
optional top-level `cursor` object (requires Eshu core `>=0.1.1`).

| Situation | Result | Cursor |
| --- | --- | --- |
| First claim, changed package, or rotated config | `complete` with facts | advance: new digest, `etag`, `full_at` = now |
| `304` to stored `ETag` (single-request fetches) | `unchanged`, zero facts | refresh: digest and `full_at` carried forward |
| Fetched facts hash to stored digest | `unchanged`, zero facts | refresh: digest and `full_at` carried forward, `etag` updated |
| `partial`, degraded `complete`, empty digest, or invalid cursor update | as before, `freshness_hint` cleared | advance to `package-registry-unconfirmed` sentinel (`hold: false`, empty `etag` and metadata) |
| `retryable` or `terminal` | as before | none (`"cursor"` omitted; `scope_cursor` omitted unless input cursor was `ignored_invalid`) |

The digest is `packageFreshnessHint` over each emitted fact's kind, stable key,
and payload on a clean `complete` scan. A stored cursor is trusted only when
`cursor_value` is non-empty and not `package-registry-unconfirmed`,
`config_fingerprint` matches, `digest_version` is `pkg-registry-cursor-v1`, and
`full_at` is under 24 hours old (within clock-skew allowance).
`config_fingerprint` hashes non-secret settings only; credentials never enter
it. On `410` or `412` to a conditional request, the collector retries once
without `If-None-Match`. Closed `cursor_decision` tokens are `miss`, `unchanged`, `advanced`,
`ignored_invalid`, and `backstop_forced`; `held` is never emitted. Each line
also carries a closed `reason` token (`no_cursor`, `unconfirmed`,
`guard_mismatch`, `backstop_due`, `clock_skew`, `no_digest`, `digest_match`,
`digest_changed`, `etag_not_modified`, `partial`, `degraded`, `invalid_update`,
or an SDK invalid-cursor reason); anything outside the closed vocabulary
collapses to `other`.

### Failure classes

Terminal (`internal/collector/failure.go`, `internal/collector/client.go`):

| Class | Meaning |
| --- | --- |
| `invalid_config` | Activation config cannot run (including invalid `visibility`) |
| `invalid_evidence` | Metadata document cannot become facts |
| `registry_auth_denied` | Registry refused credentials (`401` or `403`) |
| `registry_terminal_failure` | Other non-retryable registry or unclassified error |
| `registry_canceled` | Claim context was canceled |
| `record_budget_exceeded` | Past fact-count bound |
| `payload_budget_exceeded` | One fact past payload-size bound |
| `result_budget_exceeded` | Encoded result past size bound |

Retryable:

| Class | Meaning |
| --- | --- |
| `claim_deadline_exceeded` | Claim deadline passed; no facts returned |
| `registry_rate_limited` | Registry throttled the fetch (`429`) |
| `registry_retryable_failure` | Transient transport error or `5xx` |

Derived scopes that `404` return `partial` with a `registry_not_found` warning;
malformed documents land as `partial` with warnings; documents past the 20 MiB
cap typically complete with a `metadata_too_large` warning fact rather than
burning retries (`internal/collector/source.go`).

## Troubleshoot

Start from the failure class on the work item:

- `invalid_config`: usually an unknown key or a `visibility` outside `unknown`,
  `public`, and `private`. Compare against `config.example.yaml`.
- Repeated `metadata_too_large` warnings: the feed document has outgrown the
  cap; narrow `packages` or limits instead of retrying.
- Quietly `partial` with `registry_not_found`: derived targets are guessing
  scopes that do not exist upstream.
- Host shows only the class: reproduce locally to read the stderr JSON line.

## Release

```bash
make ci   # vet + lint + format + tidy + 500-line cap + build + test + race
```

`make ci` mirrors `.github/workflows/ci.yml` (`go-ci / ci-complete`). See
[CONTRIBUTING.md](../../CONTRIBUTING.md) for the lane contract.

`.github/workflows/release.yml` runs on pushes to `main` (publishing moving
`main`, `latest`, and `sha-<full-sha>` tags) and on `vMAJOR.MINOR.PATCH[-pre]`
tags pointing at the protected `main` head:

1. Bump `metadata.version` in `manifest.yaml`, merge to
   `main`, then tag that merge commit `v<version>` (optional `-pre` suffix) and
   push.
2. The workflow builds `linux/amd64`, pushes to
   `ghcr.io/eshu-hq/eshu-collector-package-registry`, signs the digest with
   keyless cosign, and attaches SLSA build-provenance and SPDX SBOM
   attestations.
3. Copy the digest-pinned image reference from the job summary into the
   deployment's `seed.image`.
