// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sdkseed "github.com/eshu-hq/eshu-sdk/collector/seed"

	collector "github.com/eshu-hq/eshu-collector-package-registry/internal/collector"
)

const (
	seededBinaryName   = sdkseed.DefaultBinaryName
	seededManifestName = sdkseed.DefaultManifestName
)

// seed installs the executable and manifest through the shared SDK installer
// and returns the hex SHA-256 of the seeded binary.
func seed(dest string, executable string, manifest []byte) (string, error) {
	report, err := sdkseed.Install(sdkseed.Options{Dest: dest, ExecutablePath: executable, Manifest: manifest})
	if err != nil {
		return "", err
	}
	return report.BinarySHA256, nil
}

// TestSDKSelectImageRefPrefersFlag pins the reference precedence: a
// non-empty flag wins over the environment, one trailing newline is trimmed
// from either, and a lone newline counts as unset.
func TestSDKSelectImageRefPrefersFlag(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ flag, env, want string }{
		"flag wins":            {"flag-ref", "env-ref", "flag-ref"},
		"flag newline trimmed": {"flag-ref\n", "env-ref", "flag-ref"},
		"empty flag uses env":  {"", "env-ref", "env-ref"},
		"lone newline flag":    {"\n", "env-ref", "env-ref"},
		"env newline trimmed":  {"", "env-ref\n", "env-ref"},
		"nothing set":          {"", "", ""},
	} {
		if got := sdkseed.SelectImageRef(tc.flag, tc.env); got != tc.want {
			t.Errorf("%s: SelectImageRef(%q, %q) = %q, want %q", name, tc.flag, tc.env, got, tc.want)
		}
	}
}

// TestRunSeedReadsTheImageRefFromTheEnvironment proves the command passes
// the process environment through: COLLECTOR_IMAGE_REF stamps the manifest
// and the flag still wins over it.
func TestRunSeedReadsTheImageRefFromTheEnvironment(t *testing.T) {
	t.Parallel()

	envImage := testImageRef()
	flagImage := "ghcr.io/eshu-hq/eshu-collector-package-registry@sha256:" + strings.Repeat("cd", 32)
	lookup := func(key string) string {
		if key == sdkseed.ImageRefEnv {
			return envImage + "\n"
		}
		return ""
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"environment":   {nil, envImage},
		"flag over env": {[]string{"--image-ref", flagImage}, flagImage},
	} {
		dest := t.TempDir()
		if err := runSeed(append([]string{"--dest", dest}, tc.args...), io.Discard, lookup); err != nil {
			t.Fatalf("%s: runSeed() error = %v", name, err)
		}
		manifest, err := os.ReadFile(filepath.Join(dest, seededManifestName))
		if err != nil {
			t.Fatalf("%s: seeded manifest missing: %v", name, err)
		}
		if !strings.Contains(string(manifest), "image: "+tc.want+"\n") {
			t.Errorf("%s: manifest does not carry %q", name, tc.want)
		}
	}
}

// TestSeedRejectsMissingDest pins the destination guard: a blank destination
// fails before the executable is read.
func TestSeedRejectsMissingDest(t *testing.T) {
	t.Parallel()

	for _, dest := range []string{"", "   "} {
		if _, err := seed(dest, os.Args[0], collector.ManifestYAML); err == nil {
			t.Fatalf("seed(%q) must fail without a destination", dest)
		}
	}
}

// TestSeedCopiesExecutableAndManifest pins the happy path through seed: the
// binary is copied executable, the manifest lands byte-identical, and the
// digest names the copied binary.
func TestSeedCopiesExecutableAndManifest(t *testing.T) {
	t.Parallel()

	executable, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable() unavailable: %v", err)
	}
	dest := t.TempDir()
	digest, err := seed(dest, executable, collector.ManifestYAML)
	if err != nil {
		t.Fatalf("seed() error = %v", err)
	}
	if len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		t.Fatalf("seed() digest = %q, want lowercase hex sha256", digest)
	}
	binary, err := os.ReadFile(filepath.Join(dest, seededBinaryName))
	if err != nil {
		t.Fatalf("seeded binary missing: %v", err)
	}
	want, err := os.ReadFile(executable)
	if err != nil {
		t.Fatalf("os.ReadFile(executable) error = %v", err)
	}
	if !bytes.Equal(binary, want) {
		t.Fatal("seeded binary differs from the source executable")
	}
	if info, err := os.Stat(filepath.Join(dest, seededBinaryName)); err != nil {
		t.Fatalf("seeded binary missing: %v", err)
	} else if info.Mode().Perm()&0o111 == 0 {
		t.Fatal("seeded binary is not executable")
	}
	manifest, err := os.ReadFile(filepath.Join(dest, seededManifestName))
	if err != nil {
		t.Fatalf("seeded manifest missing: %v", err)
	}
	if !bytes.Equal(manifest, collector.ManifestYAML) {
		t.Fatal("seeded manifest differs from the embedded manifest")
	}
}

// TestSeedIsIdempotentAndRepairsDrift pins the init-container contract the
// shared installer owns: a second run reports both files unchanged, a drifted
// manifest is replaced, and no temp file is left behind.
func TestSeedIsIdempotentAndRepairsDrift(t *testing.T) {
	t.Parallel()

	source := filepath.Join(t.TempDir(), "fake-collector")
	if err := os.WriteFile(source, []byte("binary-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "component")
	opts := sdkseed.Options{Dest: dest, ExecutablePath: source, Manifest: collector.ManifestYAML}

	first, err := sdkseed.Install(opts)
	if err != nil || !first.BinaryChanged || !first.ManifestChanged {
		t.Fatalf("first Install() = %+v, %v, want both files changed", first, err)
	}
	second, err := sdkseed.Install(opts)
	if err != nil || second.BinaryChanged || second.ManifestChanged {
		t.Fatalf("second Install() = %+v, %v, want both files unchanged", second, err)
	}
	if err := os.WriteFile(filepath.Join(dest, seededManifestName), []byte("drift"), 0o600); err != nil {
		t.Fatal(err)
	}
	repaired, err := sdkseed.Install(opts)
	if err != nil || repaired.BinaryChanged || !repaired.ManifestChanged {
		t.Fatalf("repair Install() = %+v, %v, want only the manifest changed", repaired, err)
	}
	restored, err := os.ReadFile(filepath.Join(dest, seededManifestName))
	if err != nil || !bytes.Equal(restored, collector.ManifestYAML) {
		t.Fatalf("a drifted manifest was not restored (read error = %v)", err)
	}
	if info, err := os.Stat(filepath.Join(dest, seededManifestName)); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("manifest stat = %v, %v, want mode 0644", info, err)
	}
	leftovers, err := filepath.Glob(filepath.Join(dest, ".*.seed-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("seed left temp files behind: %v (glob error = %v)", leftovers, err)
	}
}

// TestRunSeedStampsImageRefEndToEnd pins the operator path through runSeed: a
// valid --image-ref lands in the seeded manifest, and an invalid one fails
// before any file is written without echoing the value.
func TestRunSeedStampsImageRefEndToEnd(t *testing.T) {
	t.Parallel()

	image := testImageRef()
	dest := t.TempDir()
	var stdout bytes.Buffer
	if err := runSeed([]string{"--dest", dest, "--image-ref", image}, &stdout, nil); err != nil {
		t.Fatalf("runSeed() error = %v", err)
	}
	manifest, err := os.ReadFile(filepath.Join(dest, seededManifestName))
	if err != nil {
		t.Fatalf("seeded manifest missing: %v", err)
	}
	if !strings.Contains(string(manifest), "image: "+image) {
		t.Fatal("seeded manifest does not carry the stamped image reference")
	}
	if !strings.Contains(stdout.String(), "seeded ") {
		t.Fatalf("runSeed() stdout = %q, want the seeded summary line", stdout.String())
	}

	badDest := filepath.Join(t.TempDir(), "rejected")
	bad := "ghcr.io/eshu-hq/eshu-collector-package-registry:latest"
	var badStdout bytes.Buffer
	if err := runSeed([]string{"--dest", badDest, "--image-ref", bad}, &badStdout, nil); err == nil {
		t.Fatal("runSeed() must reject a non-digest image reference")
	} else if strings.Contains(err.Error(), bad) {
		t.Fatalf("runSeed() error must not echo the reference: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(badDest, seededManifestName)); !os.IsNotExist(statErr) {
		t.Fatal("runSeed() must write no manifest after rejecting the image reference")
	}
}

// TestSeedRejectsUnreadableExecutable pins the binary failure path: a
// missing source executable fails before any manifest is written.
func TestSeedRejectsUnreadableExecutable(t *testing.T) {
	t.Parallel()

	dest := filepath.Join(t.TempDir(), "component")
	if _, err := seed(dest, filepath.Join(t.TempDir(), "no-such-binary"), collector.ManifestYAML); err == nil {
		t.Fatal("seed() must fail for an unreadable executable")
	}
	if _, statErr := os.Stat(filepath.Join(dest, seededManifestName)); !os.IsNotExist(statErr) {
		t.Fatal("seed() must write no manifest after the binary copy fails")
	}
}

// TestSeedRejectsFileAsDest pins the destination-creation guard: when the
// destination cannot be created, seed fails before touching the binary.
func TestSeedRejectsFileAsDest(t *testing.T) {
	t.Parallel()

	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	if _, err := seed(filepath.Join(blocker, "sub"), os.Args[0], collector.ManifestYAML); err == nil {
		t.Fatal("seed() must fail when the destination directory cannot be created")
	}
}

// TestRunSeedRequiresDest pins the missing-destination failure through the
// flag path.
func TestRunSeedRequiresDest(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	if err := runSeed([]string{}, &stdout, nil); err == nil {
		t.Fatal("runSeed() must fail without --dest")
	}
}
