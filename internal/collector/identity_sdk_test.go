// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"
	"testing"
)

// TestNormalizeEcosystemCoversOSDistroAliases pins the SDK OS alias gain:
// AlmaLinux and Rocky Linux spellings map to the canonical OS ecosystem so
// distro facts join the same identity.
func TestNormalizeEcosystemCoversOSDistroAliases(t *testing.T) {
	t.Parallel()

	for _, alias := range []string{"alma", "almalinux", "rocky", "rockylinux", "rocky-linux", "rocky linux"} {
		if got := NormalizeEcosystem(Ecosystem(alias)); got != EcosystemOS {
			t.Fatalf("NormalizeEcosystem(%q) = %q, want %q", alias, got, EcosystemOS)
		}
	}
}

// TestNormalizeKeepsNonASCIIFolding pins the SDK ASCII-only folding gain: a
// non-ASCII lookalike letter is kept as written and never shares a key with
// the ASCII package.
func TestNormalizeKeepsNonASCIIFolding(t *testing.T) {
	t.Parallel()

	identity, err := Normalize(RawIdentity{
		Ecosystem: EcosystemNPM,
		Registry:  "registry.npmjs.org",
		RawName:   "Serİlog",
	})
	if err != nil {
		t.Fatalf("Normalize(non-ASCII) error = %v", err)
	}
	if identity.NormalizedName != "serİlog" {
		t.Fatalf("Normalize(non-ASCII) = %q, want %q", identity.NormalizedName, "serİlog")
	}
	if strings.ToLower("Serİlog") == identity.NormalizedName {
		t.Fatal("Normalize(non-ASCII) folded like strings.ToLower, want ASCII-only folding")
	}
}

// TestNormalizeSwiftBlankNamespaceError pins that a swift identity without a
// source namespace fails closed.
func TestNormalizeSwiftBlankNamespaceError(t *testing.T) {
	t.Parallel()

	if _, err := Normalize(RawIdentity{
		Ecosystem: EcosystemSwift,
		Registry:  "registry.example",
		RawName:   "mylib",
	}); err == nil {
		t.Fatal("Normalize(swift blank namespace) = nil error, want error")
	} else if !strings.Contains(err.Error(), "swift") {
		t.Fatalf("Normalize(swift blank namespace) error = %v, want a swift error", err)
	}
}
