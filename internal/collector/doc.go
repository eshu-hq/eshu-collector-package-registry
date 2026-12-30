// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector is the Eshu package-registry collector.
//
// It runs through the Eshu component-extension host with the process runner:
// the host passes one bounded collector-sdk/v1alpha1 request on stdin and the
// collector returns one result on stdout. A claim names one package-registry
// scope; the collector fetches metadata over HTTPS (via explicit metadata_url,
// live native registry APIs for npm, PyPI, Go module proxy, Maven, NuGet, Cargo,
// and RubyGems, or catalog discovery for JFrog Artifactory and GitHub
// Packages), parses it with the registered ecosystem parsers (including generic
// JSON and the Artifactory package wrapper), bounds versions newest-first by
// semver and publish time while preserving dist-tag/pinned releases, and emits
// the nine core package_registry.* facts through factschema/packageregistry/v1.
// The host issues a producer grant per fact kind before the component is
// enabled; without a live grant the host refuses the facts.
//
// Boundary: this package imports only the published SDK modules
// (eshu-sdk/collector including its scopecursor and urlredact packages,
// eshu-sdk/factschema, eshu-sdk/otel, eshu-sdk/runtimecontract),
// go.opentelemetry.io/otel, the
// standard library, and its own internal helpers. It never imports go/internal, another collector
// implementation, or any core Postgres, graph, queue, or lease handle; the
// import-boundary test enforces this. The host, not this package, validates
// the result and owns claims and commits.
//
// Cursor: the host injects a durable per-scope cursor as
// Request.Config["host_scope_cursor"]. When the stored cursor is guard-matched
// (config_fingerprint, digest_version), not the unconfirmed sentinel, and
// younger than 24 hours, a single-request fetch sends its ETag as If-None-Match
// and an HTTP 304 ends the claim as ResultUnchanged without parsing; every
// ecosystem and catalog mode also compares packageFreshnessHint against the
// stored digest and ends unchanged on a match. A clean complete scan advances
// the cursor. A committed partial or degraded complete scan (or empty-digest /
// invalid-update fallback) clears generation.freshness_hint and emits the
// explicit UnconfirmedCursorValue ("package-registry-unconfirmed") sentinel
// advance (hold=false, empty ETag and metadata) so core clears prior ETag and
// metadata and forces an unconditional full emit on the next claim. A retryable
// or terminal result never carries a cursor and emits a scope_cursor stderr
// line only when an injected cursor was ignored_invalid. Handler.Handle
// delegates to Handler.HandleClaim (still evaluating host_scope_cursor) and
// returns only the SDK result; cmd/collector calls HandleClaim to encode the
// cursor update and log the stderr decision. See cursor.go for the decision
// rules and eshu-sdk/collector/scopecursor for the wire helpers.
//
// Telemetry: Handler optionally carries an OTEL Meter and Tracer wired by
// cmd/collector from eshu-sdk/otel BootstrapCollector. HandleClaim brackets
// the claim in a package_registry.observe span and the registry fetch in a
// package_registry.fetch child span, and records eshu_dp_package_registry_*
// counters and explicitly-bucketed histograms with closed-set labels only.
// The binary relays the deltas in Result.Telemetry (enforcing MaxResultBytes
// after attachment) and logs canonically to stderr; see
// docs/reference/telemetry.md.
//
// Credentials are read from environment variables named in the activation
// config and never enter facts, source URIs, logs, or statuses. URLs are
// sanitized fail-closed before emission through eshu-sdk/collector/urlredact:
// userinfo and fragments are dropped, sensitive query keys are stripped, and
// a value that cannot be taken apart is replaced rather than passed through.
package collector
