// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package packageregistry holds the embedded component manifest.
// manifest.yaml stays at the repository root so release workflows,
// Dockerfiles, and operator docs keep resolving it, and go:embed cannot
// reach a parent directory from internal/collector. The collector
// implementation lives in internal/collector and re-exports ManifestYAML
// so cmd/collector can keep seeding through collector.ManifestYAML.
package packageregistry
