# Configuration reference: package registry collector

Start from the copyable [example config](../../config.example.yaml); component identity lives in the [manifest](../../internal/collector/manifest.yaml). For the facts these settings produce, see [facts](facts.md).

`config.example.yaml` is an activation config you can copy. The
`config` map holds `targets` (one entry per feed), an optional
`derive_from_owned_packages` block (scope-derived targets, used when
no explicit target matches), and an optional `limits` block. Unknown
keys fail closed.

## Target settings

| Target key | What it does |
| --- | --- |
| `provider`, `ecosystem` | Feed flavour and package ecosystem, for example `npm`, `pypi`, `gomod`, `maven`, `nuget`, `cargo`, `composer`, or `rubygems` |
| `registry`, `scope_id` | Registry address, and the stable feed identity recorded on every fact |
| `namespace` | Owner or group scope. Required for `discovery_mode: github_packages` (and `discovery_mode: catalog` with `provider: github_packages`/`github`, as the catalog owner; the claim fails without it) and for `maven` targets with `packages` (as the group id, with `packages` holding the artifact id) |
| `source_uri` | Fallback provenance URI recorded on facts, sanitized. Collected documents record the sanitized fetched endpoint URI (`document.SourceURI`) when the provider supplies one; `source_uri` (falling back to `metadata_url`, then `api_url` / `catalog_url`, sanitized) is the fallback used when a provider omits `document.SourceURI` or on non-private pre-fetch/fetch warnings |
| `packages` | Package names to read for this feed (optional in catalog `discovery_mode`; a native single-package target accepts at most one entry) |
| `package_limit`, `version_limit` | Most packages and newest semver/publish-time versions to keep (preserving dist-tag/pinned releases). Each defaults to 20 when unset; `package_limit` must stay at or below 100 and `version_limit` at or below 200 |
| `visibility` | `unknown` (the default), `public`, or `private`; anything else fails terminal with `invalid_config` |
| `metadata_url`, `document_format` | Optional explicit metadata URL (live native/catalog discovery runs when omitted), and parser format (`native` or `artifactory_package`) |
| `discovery_mode`, `repository`, `api_url`, `catalog_url`, `owner_type` | Optional catalog discovery settings. `discovery_mode` allows `""` (single package), `"package"`, `"catalog"`, `"artifactory_aql"`, `"artifactory_storage"`, and `"github_packages"`; anything else fails with `invalid_config`. `github_packages` discovery supports only `npm`, `maven`, `nuget`, and `rubygems` ecosystems |
| `auth_mode`, `bearer_token_env`, `username_env`, `password_env` | Optional credential mode. `auth_mode` allows `""` (unset), `"none"`, `"env"`, `"token_env"`, and `"host_minted"` (with top-level `host_github_app_token`); anything else fails with `invalid_config`. The `*_env` entries name environment variables that hold registry credentials |

The optional top-level `host_github_app_token` block (`token`, `scope_id`)
provides a host-minted bearer token when a target specifies
`auth_mode: host_minted`.

The host may also inject a per-claim `host_scope_cursor` key into
`request.config`. Do not set `host_scope_cursor` in static activation
configs: `ParseSettings` strips it before strict decoding, and malformed
values fail open to a full read with stderr decision `ignored_invalid`.
In Go callers, `Handler.HandleClaim` evaluates `host_scope_cursor` and
returns the SDK result, optional cursor update, and stderr decision
(`miss`, `unchanged`, `advanced`, `ignored_invalid`, or
`backstop_forced`; `held` is never emitted); `Handler.Handle` delegates
to `HandleClaim` (still evaluating `host_scope_cursor`) and returns only
`sdk.Result`. Committed `partial` and degraded `complete` claims clear
`generation.freshness_hint` and emit the `package-registry-unconfirmed`
sentinel advance (`hold: false`, empty `etag` and `metadata`); `retryable`
and `terminal` claims omit `"cursor"` and log only their failure JSON line
on stderr unless an injected cursor was `ignored_invalid`. See
[host scope cursor](../guides/README.md#host-scope-cursor).

The derived-targets block (`derive_from_owned_packages`) takes
`enabled`, `ecosystems`, `package_limit`, and `version_limit`. It only
kicks in when no explicit target matches the claim scope, and derived
targets are public by construction. `ecosystems` defaults to `[npm]`
when empty; `package_limit` and `version_limit` each default to `1`.
Derived scopes span `npm`, `pypi`, `gomod`, `maven`, `nuget`,
`composer`, `rubygems`, and `cargo`. Seven of those fetch live
metadata (explicit registry URLs for `npm` and `pypi`, native adapters
for `gomod`, `maven`, `nuget`, `rubygems`, and `cargo`); `composer`
has no native adapter, so a composer-derived scope completes `partial`
with an `unsupported_metadata_source` warning and no package evidence.

## Credentials

Secrets never go in the config file: the `*_env` entries name
environment variables the worker exports, and you leave all three
unset for a credential-free public feed. Secret values never appear in
facts, source URIs, logs, or statuses, and config rejections name keys
without quoting what was configured. So if a config is refused, you'll
know which key to look at, and nothing sensitive leaks in the telling.

## Claim time budget and sizes

The host sets a claim's deadline to the initial lease expiry and kills
the process there. Heartbeats don't extend it. The collector stops
starting provider calls at the deadline minus the smaller of 2 seconds
or 5% of the time left, and returns a `retryable` result with
`claim_deadline_exceeded` and no facts. With no deadline,
`limits.claimTimeoutSeconds` (default 300) is the only bound.

Every per-HTTP-response metadata document is capped at a fixed
20 MiB (`maxMetadataDocumentBytes` in `internal/collector/client.go`); a larger document
completes `partial` with a `metadata_too_large` warning and no package
evidence instead of burning retries.

The other caps live in `limits` and accept both camelCase and
snake_case keys (a claim fails when both spellings disagree):

| Limit | Default | Hard ceiling |
| --- | --- | --- |
| `maxRecordsPerClaim` / `max_records_per_claim` | 50000 | 1000000 |
| `maxPayloadBytes` / `max_payload_bytes` (one fact) | 1 MiB (1048576) | 16 MiB (16777216) |
| `maxResultBytes` / `max_result_bytes` (whole result) | 3 MiB (3145728) | 256 MiB (268435456) |
| `claimTimeoutSeconds` / `claim_timeout_seconds` | 300 | 3600 |

A target with a large metadata window returns more than the host's
default 4 MiB stdout cap, so raise `process.stdout_limit_bytes` and
`limits.maxResultBytes` together. The collector fails terminal with
`result_budget_exceeded` rather than letting the host drop an
oversized result.

## Keeping the same identity when you switch

| Activation value | Must equal the in-tree value | If it differs |
| --- | --- | --- |
| `host.scope.id` | the in-tree target's `scope_id` | every stable key and `scope_id` changes, and the feed is ingested as a new scope |
| `host.scope.kind` | `package_registry` | the scope no longer matches the in-tree scope kind |
| `host.sourceSystem` | the in-tree source system, `package_registry` | `source_ref` changes on every fact |
| activation instance id | the in-tree collector instance id | `collector_instance_id` in payloads changes |

Before you enable an activation, read the values from the live in-tree
collector instance configuration and write them into the activation.
Don't copy the placeholders in `config.example.yaml`. Run only one of
the two collectors per feed: with the same scope and instance ID they
would write the same stable keys.

## Pins

Exact versions from `go.mod`, matching the published SDK pair from
[SDK compatibility](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/sdk-compatibility.md).
Please don't substitute another SDK line. There are no `replace`
directives and no `go.work` here, and you can check a pin with
`GOPROXY=proxy.golang.org go list -m <module>@<version>`. This repo
builds against `eshu-sdk`; that's simply what its `go.mod` requires.

| Module | Version |
| --- | --- |
| Go | `1.26.12` |
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.6.1-0.20261231031356-9fb3a9305f32` |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.4.0` |
| `github.com/eshu-hq/eshu-sdk/otel` | `v0.1.0` |
| `github.com/eshu-hq/eshu-sdk/runtimecontract` | `v0.5.0` |
| `gopkg.in/yaml.v3` | `v3.0.1` |
