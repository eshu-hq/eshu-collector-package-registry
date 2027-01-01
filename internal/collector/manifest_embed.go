// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import packageregistry "github.com/eshu-hq/eshu-collector-package-registry"

// ManifestYAML is the component manifest shipped with this binary. The seed
// subcommand writes it next to the binary so an init container can hand the
// host a matching manifest without a shell or the repository checkout.
// The bytes are embedded at the repository root because go:embed cannot
// reach a parent directory from this package.
var ManifestYAML = packageregistry.ManifestYAML
