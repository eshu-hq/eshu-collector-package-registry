// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"
)

func fingerprintFor(t *testing.T, target map[string]any, extra map[string]any, env map[string]string) string {
	t.Helper()
	config := testConfig(target)
	for k, v := range extra {
		config[k] = v
	}
	settings, err := ParseSettings(config, "package-registry-qa", func(key string) string { return env[key] })
	if err != nil {
		t.Fatalf("ParseSettings() error = %v", err)
	}
	claim := testClaim(cursorScopeID)
	derived := false
	resolved, derived, err := derivedTargetForScope(map[string]FetchTarget{settings.Targets[0].Base.ScopeID: settings.Targets[0]}, settings.DerivedTargets, claim.Scope.ID)
	if err != nil {
		t.Fatalf("derivedTargetForScope() error = %v", err)
	}
	return configFingerprint(claim, settings, resolved, derived)
}

func TestFingerprintIgnoresCredentialsAndURLSecrets(t *testing.T) {
	t.Parallel()

	withAuth := func(url string) map[string]any {
		target := npmTarget(cursorScopeID, url)
		target["auth_mode"] = "token_env"
		target["bearer_token_env"] = "TOKEN"
		target["username_env"] = "USER"
		target["password_env"] = "PASS"
		return target
	}
	base := fingerprintFor(t, withAuth(cursorMetadataURL), nil, map[string]string{"TOKEN": "one", "USER": "u1", "PASS": "p1"})
	rotated := fingerprintFor(t, withAuth(cursorMetadataURL), nil, map[string]string{"TOKEN": "two", "USER": "u2", "PASS": "p2"})
	if base != rotated {
		t.Fatal("rotating credentials changed the fingerprint")
	}
	secretURL := fingerprintFor(t, withAuth("https://svc:hunter2@registry.invalid/left-pad?token=hunter2#frag"), nil, nil)
	plainURL := fingerprintFor(t, withAuth("https://registry.invalid/left-pad"), nil, nil)
	if secretURL != plainURL {
		t.Fatal("userinfo, query, or fragment secrets leaked into the fingerprint input")
	}
}

func TestFingerprintChangesWithEveryFactShapingSetting(t *testing.T) {
	t.Parallel()

	base := fingerprintFor(t, npmTarget(cursorScopeID, cursorMetadataURL), nil, nil)
	mutate := func(edit func(map[string]any)) map[string]any {
		target := npmTarget(cursorScopeID, cursorMetadataURL)
		edit(target)
		return target
	}
	cases := map[string]string{
		"version_limit": fingerprintFor(t, mutate(func(m map[string]any) { m["version_limit"] = 3 }), nil, nil),
		"package_limit": fingerprintFor(t, mutate(func(m map[string]any) { m["package_limit"] = 3 }), nil, nil),
		"visibility":    fingerprintFor(t, mutate(func(m map[string]any) { m["visibility"] = "private" }), nil, nil),
		"packages":      fingerprintFor(t, mutate(func(m map[string]any) { m["packages"] = []any{"other"} }), nil, nil),
		"metadata_url":  fingerprintFor(t, mutate(func(m map[string]any) { m["metadata_url"] = "https://other.invalid/left-pad" }), nil, nil),
		"namespace":     fingerprintFor(t, mutate(func(m map[string]any) { m["namespace"] = "scope" }), nil, nil),
		"document":      fingerprintFor(t, mutate(func(m map[string]any) { m["document_format"] = "artifactory_package" }), nil, nil),
		"records limit": fingerprintFor(t, npmTarget(cursorScopeID, cursorMetadataURL), map[string]any{"limits": map[string]any{"maxRecordsPerClaim": 5}}, nil),
		"result limit":  fingerprintFor(t, npmTarget(cursorScopeID, cursorMetadataURL), map[string]any{"limits": map[string]any{"maxResultBytes": 4096}}, nil),
	}
	seen := map[string]string{base: "base"}
	for name, got := range cases {
		if got == base {
			t.Errorf("%s did not change the fingerprint", name)
		}
		if prior, dup := seen[got]; dup {
			t.Errorf("%s collides with %s", name, prior)
		}
		seen[got] = name
	}
}

func TestFingerprintIgnoresClaimTimeout(t *testing.T) {
	t.Parallel()

	base := fingerprintFor(t, npmTarget(cursorScopeID, cursorMetadataURL), nil, nil)
	got := fingerprintFor(t, npmTarget(cursorScopeID, cursorMetadataURL), map[string]any{"limits": map[string]any{"claimTimeoutSeconds": 99}}, nil)
	if got != base {
		t.Fatal("the claim timeout never changes fact content and must not invalidate the cursor")
	}
}

func TestFingerprintCoversDerivedTargetBlock(t *testing.T) {
	t.Parallel()

	derive := func(limit int) string {
		config := map[string]any{"derive_from_owned_packages": map[string]any{
			"enabled": true, "ecosystems": []any{"npm"}, "version_limit": limit,
		}}
		settings, err := ParseSettings(config, "package-registry-qa", func(string) string { return "" })
		if err != nil {
			t.Fatalf("ParseSettings() error = %v", err)
		}
		claim := testClaim(cursorScopeID)
		target, derived, err := derivedTargetForScope(nil, settings.DerivedTargets, claim.Scope.ID)
		if err != nil || !derived {
			t.Fatalf("derivedTargetForScope() = %v, %v", derived, err)
		}
		return configFingerprint(claim, settings, target, derived)
	}
	if derive(3) == derive(4) {
		t.Fatal("derived version limit did not change the fingerprint")
	}
	again := derive(3)
	if again != derive(3) {
		t.Fatal("derived fingerprint is not deterministic")
	}
}

func TestFingerprintURLRedactsUnparseableUserinfo(t *testing.T) {
	t.Parallel()

	if got := fingerprintURL("svc:SECRET@host/x"); got != "<redacted>" {
		t.Fatalf("fingerprintURL() = %q, want the redaction constant", got)
	}
	if got := fingerprintURL("registry.npmjs.org"); got != "registry.npmjs.org" {
		t.Fatalf("fingerprintURL() = %q, want a bare host kept", got)
	}
	if got := fingerprintURL("https://u:p@h.invalid/p?q=1"); got != "https://h.invalid/p" {
		t.Fatalf("fingerprintURL() = %q", got)
	}
}
