# Operate

What you'll actually see once claims are running, and what every
ending means. Run states (`complete`, `unchanged`, `partial`,
`retryable`, `terminal`) are explained in [concepts](../concepts/README.md).

## What an operator actually gets

Today the extension host passes one thing from a claim's result to the
work item: the failure class (`registry_rate_limited`,
`invalid_config`, `claim_deadline_exceeded`, and so on). The collector
writes JSON lines to stderr for local runs and tests: one failure line
when a claim fails (`retryable` or `terminal`), and one `scope_cursor`
decision line on committed claims (`complete`, `partial`, `unchanged`)
or when an injected cursor was malformed (`ignored_invalid`). A
`retryable` or `terminal` claim with no invalid injected cursor writes
only its failure line and no `scope_cursor` line. The host's process
runner drops stderr text.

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
| Any `partial` result, a degraded `complete` result (with warnings), an empty digest, or an invalid cursor update fallback | as before, with `generation.freshness_hint` cleared | advance to the `package-registry-unconfirmed` sentinel (`hold: false`, empty `etag` and `metadata`) so core clears any prior `ETag` and metadata and forces an unconditional full emit on the next claim |
| `retryable` or `terminal` | as before | none (`"cursor"` omitted; stderr writes only the failure line unless an injected cursor was `ignored_invalid`) |

The digest is `packageFreshnessHint`: a hash over each emitted fact's kind,
stable key, and payload on a clean `complete` scan, so a version added,
yanked, deprecated, or changed in any payload field produces a new digest
and a full emit. Degraded and `partial` claims leave
`generation.freshness_hint` empty so they never copy a stale clean digest
onto a degraded generation. The stored cursor is trusted only while all of
these hold: its `cursor_value` is non-empty and not
`package-registry-unconfirmed`, its `config_fingerprint` equals the
claim's, its `digest_version` is `pkg-registry-cursor-v1`, and its
`full_at` is less than 24 hours old (and not ahead of the claim clock beyond
the skew allowance). A stored `package-registry-unconfirmed` sentinel never
sends `If-None-Match` or matches as `unchanged` (even if tampered with
metadata or an `ETag`, or if the next claim is also `partial` or degraded).
Otherwise the collector does a full read and emits every fact. The 24 hour
cap bounds how long a loss of facts on the host side can go unrepaired,
because an `unchanged` claim does not move `full_at`.

`config_fingerprint` hashes the non-secret target settings (scope, target
fields, limits, schema version). Credentials never enter it, and the
cursor carries no URL, package name, or token. When the registry answers
`410` or `412` to a conditional request, the collector repeats the fetch
once without `If-None-Match`. Committed claims (`complete`, `partial`,
`unchanged`) write one stderr line
`{"event":"scope_cursor","cursor_decision":...}` with a closed decision
(`miss`, `unchanged`, `advanced`, `ignored_invalid`, `backstop_forced`)
and a closed reason token; `held` is never emitted. `retryable` and
`terminal` claims write a failure JSON line on stderr and emit no
`scope_cursor` line unless an injected cursor was malformed
(`ignored_invalid`), in which case the malformed cursor is ignored and the
claim runs a full read.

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
