// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"regexp"

	"github.com/eshu-hq/eshu-sdk/collector/urlredact"
)

var warningURLPattern = regexp.MustCompile(`https?://\S+`)

// sanitizeURL drops userinfo, fragments, and sensitive query keys from a URL
// so it can be emitted in a fact. It delegates to the canonical
// eshu-sdk/collector/urlredact rule and fails closed: a value that cannot be
// taken apart, or a non-hierarchical value carrying userinfo, is replaced
// with the empty string, never passed through.
func sanitizeURL(raw string) string {
	return urlredact.SanitizeURL(raw)
}

// sanitizeText redacts credential-shaped URLs inside free-text messages.
func sanitizeText(input string) string {
	return warningURLPattern.ReplaceAllStringFunc(input, sanitizeURL)
}
