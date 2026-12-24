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
// (eshu-sdk/collector, eshu-sdk/factschema), the standard library, and its
// own internal helpers. It never imports go/internal, another collector
// implementation, or any core Postgres, graph, queue, or lease handle; the
// import-boundary test enforces this. The host, not this package, validates
// the result and owns claims and commits.
//
// Credentials are read from environment variables named in the activation
// config and never enter facts, source URIs, logs, or statuses. URLs are
// sanitized fail-closed before emission: userinfo is dropped, sensitive query
// keys are stripped, and a value that cannot be taken apart is replaced rather
// than passed through.
package collector
