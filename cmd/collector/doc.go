// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command collector is the Eshu package-registry collector entrypoint. With
// no arguments (or --sdk-stdio) it serves one claim: it reads one
// collector-sdk/v1alpha1 request from stdin, bootstraps canonical OTEL
// telemetry via eshu-sdk/otel BootstrapCollector (W3C trace context from the
// request or TRACEPARENT/TRACESTATE env, eshu_dp_package_registry_* deltas
// relayed in Result.Telemetry, canonical JSON logs to stderr), and writes
// one pure JSON result to stdout. With the seed subcommand it writes its
// own binary and manifest into a directory so an init container can install
// the component without a shell.
package main
