// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func writeHTTPTestBody(t *testing.T, w io.Writer, body string) {
	t.Helper()
	if _, err := io.WriteString(w, body); err != nil {
		t.Errorf("io.WriteString() error = %v", err)
	}
}

func mustMarshalTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return encoded
}

func mustPayloadString(t *testing.T, payload map[string]any, key string) string {
	t.Helper()
	v, ok := payload[key].(string)
	if !ok {
		t.Fatalf("payload[%q] = %T (%v), want string", key, payload[key], payload[key])
	}
	return v
}

func TestArtifactoryAndGitHubCatalogEdgeCases(t *testing.T) {
	t.Parallel()

	// Test ParseCatalogBundleMetadata and artifactory artifact coord variations directly.
	bundleJSON := `{
		"hosting": [
			{"provider": "jfrog", "repository": "maven-local", "repository_type": "local", "ecosystem": "maven"},
			{"provider": "", "repository": "skip"}
		],
		"packages": [
			{
				"name": "widget",
				"namespace": "com.acme",
				"ecosystem": "maven",
				"visibility": "private",
				"versions": [{
					"version": "1.2.3",
					"published_at": "2026-01-01T00:00:00Z",
					"artifacts": [{"key": "com/acme/widget/1.2.3/widget-1.2.3.jar", "url": "https://jfrog.invalid/repo/w.jar", "size": 100, "sha256": "abc"}]
				}]
			},
			{"name": ""}
		],
		"warnings": [
			{"warning_key": "k1", "warning_code": "package_limit_truncated", "message": "truncated"}
		]
	}`
	parsed, err := ParseCatalogBundleMetadata(MetadataParserContext{
		Ecosystem:           EcosystemGeneric,
		Registry:            "jfrog.invalid",
		ScopeID:             "artifactory://jfrog.invalid/maven-local",
		GenerationID:        "gen-1",
		CollectorInstanceID: "col-1",
	}, []byte(bundleJSON))
	if err != nil {
		t.Fatalf("ParseCatalogBundleMetadata() error = %v", err)
	}
	if len(parsed.Hosting) != 1 || len(parsed.Packages) != 1 || len(parsed.Versions) != 1 || len(parsed.Artifacts) != 1 || len(parsed.Warnings) != 1 {
		t.Fatalf("unexpected parsed counts: %+v", parsed)
	}
	if parsed.Packages[0].Identity.Ecosystem != EcosystemMaven || parsed.Packages[0].Visibility != VisibilityPrivate {
		t.Fatalf("package metadata = %+v", parsed.Packages[0])
	}

	// Test Maven / scoped NPM / generic coordinate parsing helpers.
	name, ns, ver := parseArtifactoryArtifactCoords(EcosystemMaven, "com/acme/widget/1.2.3", "widget-1.2.3.jar")
	if name != "widget" || ns != "com.acme" || ver != "1.2.3" {
		t.Fatalf("maven coords = (%q, %q, %q)", name, ns, ver)
	}
	name, ns, ver = parseArtifactoryArtifactCoords(EcosystemNPM, "@acme/ui/-", "ui-2.0.1.tgz")
	if name != "@acme/ui" || ns != "" || ver != "2.0.1" {
		t.Fatalf("scoped npm coords = (%q, %q, %q)", name, ns, ver)
	}
	name, _, ver = parseArtifactoryArtifactCoords(EcosystemPyPI, "requests", "requests-2.32.0.whl")
	if name != "requests" || ver != "2.32.0" {
		t.Fatalf("pypi coords = (%q, %q)", name, ver)
	}

	// Test GitHub helper coverage across package types + Link header edge cases.
	for _, tc := range []struct {
		eco  Ecosystem
		want string
	}{
		{EcosystemNPM, "npm"},
		{EcosystemMaven, "maven"},
		{EcosystemNuGet, "nuget"},
		{EcosystemRubyGems, "rubygems"},
		{EcosystemGoModule, ""},
	} {
		if got := githubPackagesType(tc.eco); got != tc.want {
			t.Fatalf("githubPackagesType(%q) = %q, want %q", tc.eco, got, tc.want)
		}
	}
	if got := githubPackageNamespace(EcosystemMaven, "acme-org"); got != "acme-org" {
		t.Fatalf("githubPackageNamespace(maven) = %q", got)
	}
	if got, rejected := parseGitHubNextLink("https://api.github.com/orgs/acme/packages", `<https://evil.invalid/page=2>; rel="next"`); got != "" || !rejected {
		t.Fatalf("cross-host next link must be rejected, got %q", got)
	}

	// Error / unsupported provider checks in FetchMetadata catalog dispatch.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	defer server.Close()
	provider := HTTPMetadataProvider{Client: server.Client()}

	if _, err := provider.FetchMetadata(context.Background(), FetchTarget{
		Base:          TargetConfig{Provider: "unknown", Ecosystem: EcosystemNPM, Namespace: "acme"},
		DiscoveryMode: DiscoveryModeCatalog,
	}); err == nil {
		t.Fatal("unsupported catalog provider must fail")
	}
	// Auth denial during Artifactory repo lookup short-circuits cleanly.
	if _, err := provider.FetchMetadata(context.Background(), FetchTarget{
		Base:          TargetConfig{Provider: "jfrog", Ecosystem: EcosystemNPM, Registry: server.URL + "/artifactory/api/npm/local"},
		DiscoveryMode: DiscoveryModeArtifactoryAQL,
		Repository:    "local",
	}); !isAuthOrRateFailure(err) {
		t.Fatalf("401 on repo check = %v, want auth failure", err)
	}
}

func TestArtifactoryGitHubCatalogAndFactValidationEdges(t *testing.T) {
	t.Parallel()

	// Artifactory parameter validation & storage/AQL errors
	badServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/repositories/bad-aql":
			writeHTTPTestBody(t, w, `{"key":"bad-aql","rclass":"local","packageType":"pypi"}`)
		case "/artifactory/api/search/aql":
			writeHTTPTestBody(t, w, `{`)
		case "/artifactory/api/storage/bad-storage":
			writeHTTPTestBody(t, w, `{`)
		case "/gh/orgs/bad-vers/packages":
			writeHTTPTestBody(t, w, `[{"name":"pkg1","package_type":"npm"},{"name":""}]`)
		case "/gh/orgs/bad-vers/packages/npm/pkg1/versions":
			http.NotFound(w, r)
		case "/gh/orgs/rate-vers/packages":
			writeHTTPTestBody(t, w, `[{"name":"pkg1","package_type":"npm"}]`)
		case "/gh/orgs/rate-vers/packages/npm/pkg1/versions":
			http.Error(w, "denied", http.StatusUnauthorized)
		case "/gh/orgs/bad-json/packages":
			writeHTTPTestBody(t, w, `{`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer badServer.Close()
	provider := HTTPMetadataProvider{Client: badServer.Client()}
	ctx := context.Background()

	if _, err := provider.fetchArtifactoryCatalog(ctx, FetchTarget{}); err == nil {
		t.Fatal("missing artifactory repository must fail")
	}
	if _, err := provider.fetchArtifactoryCatalog(ctx, FetchTarget{Repository: "local"}); err == nil {
		t.Fatal("missing artifactory apiBase must fail")
	}
	if _, err := provider.fetchArtifactoryCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "jfrog", Ecosystem: EcosystemPyPI, Registry: badServer.URL + "/artifactory/api/pypi/bad-aql"},
		DiscoveryMode: DiscoveryModeArtifactoryAQL,
		Repository:    "bad-aql",
	}); err == nil {
		t.Fatal("broken AQL JSON must fail")
	}
	if _, err := provider.fetchArtifactoryCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "jfrog", Ecosystem: EcosystemPyPI},
		APIURL:        badServer.URL + "/artifactory",
		DiscoveryMode: DiscoveryModeArtifactoryAQL,
		Repository:    "missing-repo",
	}); err == nil {
		t.Fatal("404 on AQL must fail")
	}
	if _, err := provider.fetchArtifactoryCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "jfrog", Ecosystem: EcosystemGeneric},
		APIURL:        badServer.URL + "/artifactory",
		DiscoveryMode: DiscoveryModeArtifactoryStorage,
		Repository:    "bad-storage",
	}); err == nil {
		t.Fatal("broken storage JSON must fail")
	}
	if _, err := provider.fetchArtifactoryCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "jfrog", Ecosystem: EcosystemGeneric},
		APIURL:        badServer.URL + "/artifactory",
		DiscoveryMode: DiscoveryModeArtifactoryStorage,
		Repository:    "missing-repo",
	}); err == nil {
		t.Fatal("404 on storage must fail")
	}

	if got := artifactoryAPIBase(FetchTarget{RegistryURL: "jfrog.invalid"}); got != "https://jfrog.invalid" {
		t.Fatalf("artifactoryAPIBase(schemeless) = %q", got)
	}
	items := artifactoryStorageItems("repo", []artifactoryStorageFile{
		{URI: ""},
		{URI: "/top-level-1.0.0.tar.gz"},
	})
	if len(items) != 1 || items[0].Path != "" {
		t.Fatalf("artifactoryStorageItems = %+v", items)
	}
	if name, _, ver := parseArtifactoryArtifactCoords(EcosystemGeneric, ".", "solo"); name != "solo" || ver != "" {
		t.Fatalf("generic unversioned = (%q, %q)", name, ver)
	}
	if name, _, ver := parseArtifactoryArtifactCoords(EcosystemGeneric, "", "widget-2.1.0.tgz"); name != "widget" || ver != "2.1.0" {
		t.Fatalf("generic root hyphen = (%q, %q)", name, ver)
	}
	if name, _, ver := parseArtifactoryArtifactCoords(EcosystemPyPI, "otherdir", "pkg-abc.whl"); name != "otherdir" || ver != "" {
		t.Fatalf("non-numeric trailing version = (%q, %q)", name, ver)
	}

	// GitHub catalog error branches + 404 version fallback
	if _, err := provider.fetchGitHubPackagesCatalog(ctx, FetchTarget{}); err == nil {
		t.Fatal("missing github namespace must fail")
	}
	ghFallback, err := provider.fetchGitHubPackagesCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "github_packages", Ecosystem: EcosystemNPM, Namespace: "bad-vers"},
		APIURL:        badServer.URL + "/gh",
		DiscoveryMode: DiscoveryModeGitHubPackages,
	})
	if err != nil {
		t.Fatalf("404 versions should fall back gracefully: %v", err)
	}
	if len(ghFallback.Body) == 0 {
		t.Fatal("expected non-empty fallback bundle")
	}
	if _, err := provider.fetchGitHubPackagesCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "github_packages", Ecosystem: EcosystemNPM, Namespace: "rate-vers"},
		APIURL:        badServer.URL + "/gh",
		DiscoveryMode: DiscoveryModeGitHubPackages,
	}); err == nil {
		t.Fatal("401 on github versions must fail")
	}
	if _, err := provider.fetchGitHubPackagesCatalog(ctx, FetchTarget{
		Base:          TargetConfig{Provider: "github_packages", Ecosystem: EcosystemNPM, Namespace: "bad-json"},
		APIURL:        badServer.URL + "/gh",
		DiscoveryMode: DiscoveryModeGitHubPackages,
	}); err == nil {
		t.Fatal("invalid github package list JSON must fail")
	}
	if got, rejected := parseGitHubNextLink("https://api.github.com/orgs/x/packages", `<https://api.github.com/next>`); got != "" || rejected {
		t.Fatalf("missing rel=next must return empty, got %q", got)
	}
	if got, rejected := parseGitHubNextLink("https://api.github.com/orgs/x/packages", `malformed; rel="next"`); got != "" || !rejected {
		t.Fatalf("missing angle brackets must return empty, got %q", got)
	}
	if got := githubPackageEcosystem("custom-unknown", EcosystemMaven); got != EcosystemMaven {
		t.Fatalf("githubPackageEcosystem fallback = %q, want maven", got)
	}

	// Exercise fact validation errors & maintainer edge cases
	validObsPkg := PackageIdentity{Ecosystem: EcosystemNPM, Registry: "registry.npmjs.org", RawName: "left-pad"}
	if _, err := NewPackageEnvelope(PackageObservation{Identity: validObsPkg, GenerationID: "g", CollectorInstanceID: "c"}, SourceSystem); err == nil {
		t.Fatal("expected missing scope_id error")
	}
	if _, err := NewPackageVersionEnvelope(PackageVersionObservation{Package: validObsPkg, Version: "1.0.0", ScopeID: "s", GenerationID: "g"}, SourceSystem); err == nil {
		t.Fatal("expected missing collector_instance_id error")
	}
	if _, err := NewVulnerabilityHintEnvelope(VulnerabilityHintObservation{Package: validObsPkg, ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c"}, SourceSystem); err == nil {
		t.Fatal("expected blank advisory_id error")
	}
	if _, err := NewVulnerabilityHintEnvelope(VulnerabilityHintObservation{Package: validObsPkg, ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c", AdvisoryID: "CVE-1"}, SourceSystem); err == nil {
		t.Fatal("expected blank advisory_source error")
	}
	if _, err := NewRepositoryHostingEnvelope(RepositoryHostingObservation{ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c"}, SourceSystem); err == nil {
		t.Fatal("expected blank provider error")
	}
	if _, err := NewRepositoryHostingEnvelope(RepositoryHostingObservation{ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c", Provider: "jfrog"}, SourceSystem); err == nil {
		t.Fatal("expected blank registry error")
	}
	if _, err := NewRepositoryHostingEnvelope(RepositoryHostingObservation{ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c", Provider: "jfrog", Registry: "jfrog.invalid"}, SourceSystem); err == nil {
		t.Fatal("expected blank repository error")
	}
	if _, err := NewPackageArtifactEnvelope(PackageArtifactObservation{Package: validObsPkg, Version: "1.0.0", ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c"}, SourceSystem); err == nil {
		t.Fatal("expected blank artifact_key error")
	}
	if got := correlationAnchors(" ", ""); got != nil {
		t.Fatalf("correlationAnchors(blank) = %v, want nil", got)
	}
	if got := sanitizeMaintainers([]string{"only@email.invalid", " "}); got != nil {
		t.Fatalf("sanitizeMaintainers(only emails) = %v, want nil", got)
	}
	if got := cloneSanitizedStrings([]string{" ", "http://[::1"}); got != nil {
		t.Fatalf("cloneSanitizedStrings(blank) = %v, want nil", got)
	}
}

var _ = io.Discard
