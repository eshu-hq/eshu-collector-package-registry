// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"
	"testing"
)

// TestSanitizeURLAdoptsURLRedact pins the urlredact behavior sanitizeURL
// delegates to: every legacy sensitive query key still drops, the canonical
// substring predicate also drops compound credential keys the old exact list
// kept (refresh_token, client_secret), fragments are stripped, and
// non-hierarchical values without userinfo (purls) survive.
func TestSanitizeURLAdoptsURLRedact(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "empty", value: "   ", want: ""},
		{name: "unparseable fails closed", value: "https://[::1", want: ""},
		{name: "opaque userinfo fails closed", value: "svc:SECRET@h.internal/tool", want: ""},
		{name: "scheme-relative userinfo fails closed", value: "//svc:SECRET@h.internal/tool", want: ""},
		{name: "mailto is userinfo-shaped", value: "mailto:user@example.com", want: ""},
		{name: "purl preserved", value: "pkg:npm/lodash@4.17.21", want: "pkg:npm/lodash@4.17.21"},
		{name: "purl fragment stripped", value: "pkg:npm/lodash@4.17.21#access_token=secret", want: "pkg:npm/lodash@4.17.21"},
		{name: "opaque tool name preserved", value: "mcp:tool/name", want: "mcp:tool/name"},
		{
			name:  "hierarchical userinfo query and fragment stripped",
			value: "https://user:pass@registry.example.com/pkg?page=2&access_token=tok&X-Amz-Signature=abc#frag",
			want:  "https://registry.example.com/pkg?page=2",
		},
		{
			name:  "compound credential keys drop under canonical predicate",
			value: "https://registry.example.com/pkg?keep=1&refresh_token=a&client_secret=b&my_api_key=c",
			want:  "https://registry.example.com/pkg?keep=1",
		},
		{name: "clean url unchanged", value: "https://registry.example.com/pkg?n=50", want: "https://registry.example.com/pkg?n=50"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := sanitizeURL(tt.value); got != tt.want {
				t.Errorf("sanitizeURL(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

// TestSanitizeURLDropsEveryLegacySensitiveQueryKey proves the urlredact
// adoption loses none of the sixteen keys the former local exact list
// dropped, case-insensitively.
func TestSanitizeURLDropsEveryLegacySensitiveQueryKey(t *testing.T) {
	t.Parallel()

	keys := []string{
		"access_token", "api_key", "apikey", "auth", "authorization", "jwt",
		"key", "password", "passwd", "secret", "sig", "signature", "token",
		"x-amz-credential", "x-amz-security-token", "x-amz-signature",
		"Access_Token", "API_KEY", "Token",
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			got := sanitizeURL("https://registry.example.com/pkg?keep=1&" + key + "=SENTINEL")
			if strings.Contains(got, "SENTINEL") || strings.Contains(got, key) {
				t.Errorf("sanitizeURL kept legacy sensitive key %q: %q", key, got)
			}
			if !strings.Contains(got, "keep=1") {
				t.Errorf("sanitizeURL dropped benign key alongside %q: %q", key, got)
			}
		})
	}
}

// TestSafeSourceURIAdoptsURLRedact covers the client-side caller: query and
// fragment always strip, opaque credentials drop, and purls keep flowing.
func TestSafeSourceURIAdoptsURLRedact(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "empty", value: "  ", want: ""},
		{name: "schemeless drops", value: "registry.example.com/pkg", want: ""},
		{name: "unparseable drops", value: "https://[::1", want: ""},
		{name: "opaque userinfo drops", value: "svc:SECRET@h.internal:5432/tool", want: ""},
		{name: "purl preserved", value: "pkg:npm/lodash@4.17.21", want: "pkg:npm/lodash@4.17.21"},
		{
			name:  "userinfo query and fragment stripped",
			value: "https://user:pass@registry.example.com/pkg?token=a#frag",
			want:  "https://registry.example.com/pkg",
		},
		{name: "clean url unchanged", value: "https://registry.example.com/pkg", want: "https://registry.example.com/pkg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := safeSourceURI(tt.value); got != tt.want {
				t.Errorf("safeSourceURI(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

// TestSanitizeTextAdoptsURLRedact proves free-text redaction follows the same
// canonical rule through sanitizeURL.
func TestSanitizeTextAdoptsURLRedact(t *testing.T) {
	t.Parallel()

	got := sanitizeText("see https://user:pass@registry.example.com/pkg?refresh_token=a&keep=1 end")
	want := "see https://registry.example.com/pkg?keep=1 end"
	if got != want {
		t.Errorf("sanitizeText() = %q, want %q", got, want)
	}
}
