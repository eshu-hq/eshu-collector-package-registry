# Operate

What you'll actually see once claims are running, and what every
ending means. Run states (`complete`, `unchanged`, `partial`,
`retryable`, `terminal`) are explained in [concepts](../concepts/README.md).

## What an operator actually gets

Today the extension host passes one thing from a claim's result to the
work item: the failure class (`registry_rate_limited`,
`invalid_config`, `claim_deadline_exceeded`, and so on). The collector
writes JSON lines to stderr for local runs and tests (one failure line
when a claim fails, one `scope_cursor` decision line when a cursor
decision was made), and the host's process runner drops the text.

The in-tree collector emitted fetch spans and counters. This one has no
equivalent and declares no `telemetry.metricsPrefix`: a per-claim
process whose stderr the host drops, reporting over an SDK result with
no metrics field, simply has no channel to emit metrics under a
declared prefix. So don't go looking for a dashboard; the failure
class is the signal.

## Host scope cursor

From `0.3.0` the collector uses the host's per-scope cursor to skip work
when a package has not changed. The host injects the stored cursor as
`config.host_scope_cursor`; the collector answers with an optional
top-level `cursor` object next to the SDK result. The collector needs
Eshu core `>=0.1.1`, which accepts that object.

| Situation | Result | Cursor |
| --- | --- | --- |
| First claim, a changed package, or a rotated config | `complete` with facts | advance: new digest, `etag`, `full_at` set to now |
| The registry answers `304` to the stored `ETag` (single-request fetches that send an `ETag`) | `unchanged`, zero facts, metadata not parsed | refresh: digest and `full_at` carried forward |
| The fetched facts hash to the stored digest | `unchanged`, zero facts | refresh: digest and `full_at` carried forward, `etag` updated |
| Any `partial` result, or a `complete` one with warnings | as before | `hold`: the stored cursor stays as it was |
| `retryable` or `terminal` | as before | none |

The digest is `packageFreshnessHint`: a hash over each emitted fact's kind,
stable key, and payload, so a version added, yanked, deprecated, or changed
in any payload field produces a new digest and a full emit. The stored
cursor is trusted only while all of these hold: its `config_fingerprint`
equals the claim's, its `digest_version` is `pkg-registry-cursor-v1`, and
its `full_at` is less than 24 hours old. Otherwise the collector does a
full read and emits every fact. The 24 hour cap bounds how long a loss of
facts on the host side can go unrepaired, because an `unchanged` claim does
not move `full_at`.

`config_fingerprint` hashes the non-secret target settings (scope, target
fields, limits, schema version). Credentials never enter it, and the
cursor carries no URL, package name, or token. When the registry answers
`410` or `412` to a conditional request, the collector repeats the fetch
once without `If-None-Match`. Each claim writes one stderr line
`{"event":"scope_cursor","cursor_decision":...}` with a closed decision
(`miss`, `unchanged`, `advanced`, `held`, `ignored_invalid`,
`backstop_forced`) and a closed reason token; a malformed injected cursor
is ignored and the claim runs a full read.

## Failure classes

Terminal means a person needs to change something. Retryable means
the host can try again later. These come from `internal/collector/failure.go` and the
registry classes in `internal/collector/client.go`.

Terminal:

| Class | What happened |
| --- | --- |
| `invalid_config` | The activation config can't run, including a bad `visibility` value |
| `invalid_evidence` | The metadata document can't become facts |
| `registry_auth_denied` | The registry refused the credentials (401 or 403) |
| `registry_terminal_failure` | Any other non-retryable registry failure, and the fallback for unclassified errors |
| `registry_canceled` | The claim's context was cancelled |
| `record_budget_exceeded` | Past the fact-count bound |
| `payload_budget_exceeded` | One fact past its payload-size bound |
| `result_budget_exceeded` | The encoded result past its size bound |

Retryable:

| Class | What happened |
| --- | --- |
| `claim_deadline_exceeded` | The claim deadline passed; no facts are returned |
| `registry_rate_limited` | The registry throttled the fetch (429) |
| `registry_retryable_failure` | A transient transport error or a 5xx response |

Some outcomes that look like failures don't carry a failure class at
all, and they're worth knowing about. A derived scope that 404s comes
back `partial` with a `registry_not_found` warning fact, and a document
that parses as malformed also lands as partial with warnings rather
than as a failed claim. A document past the 20 MiB cap is odder still:
the error itself is the terminal class `registry_metadata_too_large`,
but the claim normally completes with a single `metadata_too_large`
warning fact instead of burning retries (see `internal/collector/source.go`).
