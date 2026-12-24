// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"errors"
	"strings"
	"testing"

	sdkseed "github.com/eshu-hq/eshu-sdk/collector/seed"

	collector "github.com/eshu-hq/eshu-collector-package-registry/internal/collector"
)

// testImageRef returns a digest-pinned reference that satisfies
// sdkseed.ImageRefPattern.
func testImageRef() string {
	return "ghcr.io/eshu-hq/eshu-collector-package-registry@sha256:" + strings.Repeat("ab", 32)
}

// TestSDKManifestForEmptyImageLeavesManifestUntouched pins the default seed path:
// without a reference the embedded placeholder ships unchanged.
func TestSDKManifestForEmptyImageLeavesManifestUntouched(t *testing.T) {
	t.Parallel()

	got, err := sdkseed.ManifestFor(collector.ManifestYAML, "")
	if err != nil {
		t.Fatalf("sdkseed.ManifestFor() error = %v", err)
	}
	if string(got) != string(collector.ManifestYAML) {
		t.Fatal("empty image must leave the manifest unchanged")
	}
}

// TestSDKManifestForRejectsBadImage pins fail-closed stamping: an invalid
// reference aborts before any file is written, and the seeded error never
// echoes the value.
func TestSDKManifestForRejectsBadImage(t *testing.T) {
	t.Parallel()

	bad := "ghcr.io/eshu-hq/eshu-collector-package-registry:latest"
	if _, err := sdkseed.ManifestFor(collector.ManifestYAML, bad); !errors.Is(err, sdkseed.ErrInvalidImageRef) {
		t.Fatalf("ManifestFor() error = %v, want ErrInvalidImageRef for a non-digest reference", err)
	} else if strings.Contains(err.Error(), bad) {
		t.Fatalf("error must not echo the reference: %v", err)
	}
	if _, err := sdkseed.ManifestFor(collector.ManifestYAML, "  "); !errors.Is(err, sdkseed.ErrInvalidImageRef) {
		t.Fatalf("ManifestFor() error = %v, want ErrInvalidImageRef for a blank reference", err)
	}
}

// TestSDKManifestForStampsEmbeddedManifest pins the operator path: a valid
// digest-pinned reference replaces the placeholder artifact image and
// nothing else.
func TestSDKManifestForStampsEmbeddedManifest(t *testing.T) {
	t.Parallel()

	image := testImageRef()
	got, err := sdkseed.ManifestFor(collector.ManifestYAML, image)
	if err != nil {
		t.Fatalf("sdkseed.ManifestFor() error = %v", err)
	}
	if count := strings.Count(string(got), "image: "+image); count != 1 {
		t.Fatalf("stamped manifest carries %d stamped image lines, want 1", count)
	}
	if strings.Contains(string(got), "sha256:"+strings.Repeat("0", 64)) {
		t.Fatal("stamped manifest still carries the placeholder digest")
	}
}

// TestSDKStampImageRejectsZeroImageLines pins that a manifest without an
// artifact image cannot be stamped: the reference would be silently dropped.
func TestSDKStampImageRejectsZeroImageLines(t *testing.T) {
	t.Parallel()

	manifest := []byte("apiVersion: eshu.dev/v1alpha1\nkind: ComponentPackage\n")
	if _, err := sdkseed.StampImageRef(manifest, testImageRef()); !errors.Is(err, sdkseed.ErrManifestImage) {
		t.Fatalf("StampImageRef() error = %v, want ErrManifestImage without an artifact image line", err)
	}
}

// TestSDKStampImageRejectsTwoImageLines pins that a manifest with two artifact
// images cannot be stamped: the stamp would otherwise apply twice.
func TestSDKStampImageRejectsTwoImageLines(t *testing.T) {
	t.Parallel()

	manifest := []byte("artifacts:\n  - image: old-one\n  - image: old-two\n")
	if _, err := sdkseed.StampImageRef(manifest, testImageRef()); !errors.Is(err, sdkseed.ErrManifestImage) {
		t.Fatalf("StampImageRef() error = %v, want ErrManifestImage with two artifact image lines", err)
	}
}

// TestSDKStampImagePreservesLinePrefix pins the literal replacement: only the
// value changes, so indentation and YAML quoting survive and no "$1"-style
// template expansion can alter the digest.
func TestSDKStampImagePreservesLinePrefix(t *testing.T) {
	t.Parallel()

	image := testImageRef()
	manifest := []byte("artifacts:\n    - platform: linux/amd64\n      image: old-value\n")
	got, err := sdkseed.StampImageRef(manifest, image)
	if err != nil {
		t.Fatalf("sdkseed.StampImageRef() error = %v", err)
	}
	if want := "      image: " + image + "\n"; !strings.Contains(string(got), want) {
		t.Fatalf("sdkseed.StampImageRef() = %q, want line %q", got, want)
	}
}
