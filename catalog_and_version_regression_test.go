// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestF3GitHubPackagesNPMRetainsOwnerScopePackageID(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orgs/acme-org/packages":
			writeHTTPTestBody(t, w, `[
				{"name":"core-lib","package_type":"npm","visibility":"private"},
				{"name":"@acme-org/already-scoped","package_type":"npm","visibility":"private"}
			]`)
		case "/orgs/acme-org/packages/npm/core-lib/versions":
			writeHTTPTestBody(t, w, `[{"id":1,"name":"1.0.0","created_at":"2026-01-01T00:00:00Z"}]`)
		case "/orgs/acme-org/packages/npm/@acme-org/already-scoped/versions":
			writeHTTPTestBody(t, w, `[{"id":2,"name":"2.0.0","created_at":"2026-01-01T00:00:00Z"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	const scopeID = "github://npm.pkg.github.com/acme-org"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":       "github_packages",
			"ecosystem":      "npm",
			"registry":       "https://npm.pkg.github.com",
			"api_url":        server.URL,
			"namespace":      "acme-org",
			"discovery_mode": "github_packages",
			"scope_id":       scopeID,
		}),
	})
	if res.State != sdk.ResultComplete {
		t.Fatalf("State=%q, want complete (statuses=%+v)", res.State, res.Statuses)
	}
	assertFactsDecodeAll(t, res.Facts)
	var pkgIDs []string
	for _, f := range res.Facts {
		if f.Kind == FactKindPackage {
			pkgIDs = append(pkgIDs, mustPayloadString(t, f.Payload, "package_id"))
		}
	}
	slices.Sort(pkgIDs)
	want := []string{
		"npm://npm.pkg.github.com/@acme-org/already-scoped",
		"npm://npm.pkg.github.com/@acme-org/core-lib",
	}
	if !slices.Equal(pkgIDs, want) {
		t.Fatalf("package_ids = %v, want %v", pkgIDs, want)
	}
}

func TestF4ArtifactoryAQLTruncationReturnsPartialWithWarning(t *testing.T) {
	t.Parallel()

	var lastQuery atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/repositories/range-repo", "/artifactory/api/repositories/plusone-repo":
			writeHTTPTestBody(t, w, `{"key":"repo","rclass":"local","packageType":"npm"}`)
		case "/artifactory/api/search/aql":
			bodyBytes, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("ReadAll error = %v", err)
				return
			}
			q := string(bodyBytes)
			lastQuery.Store(q)
			if strings.Contains(q, "range-repo") {
				writeHTTPTestBody(t, w, `{
					"results": [
						{"repo":"range-repo","path":"alpha/-","name":"alpha-1.0.0.tgz","modified":"2026-01-01T00:00:00Z"}
					],
					"range": {"start_pos": 0, "end_pos": 1, "total": 250}
				}`)
				return
			}
			// Return 101 items (maxItems=100 + 1 sentinel) for a single package so pkgLimit isn't hit.
			var b strings.Builder
			b.WriteString(`{"results":[`)
			for i := 0; i < 101; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"repo":"plusone-repo","path":"alpha/-","name":"alpha-1.0.%d.tgz","modified":"2026-01-01T00:00:00Z"}`, i)
			}
			b.WriteString(`]}`)
			writeHTTPTestBody(t, w, b.String())
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	for _, repo := range []string{"range-repo", "plusone-repo"} {
		scopeID := "artifactory://jfrog.invalid/" + repo
		res := handler.Handle(context.Background(), Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           testClaim(scopeID),
			Contract:        Contract(),
			Config: testConfig(map[string]any{
				"provider":       "jfrog",
				"ecosystem":      "npm",
				"registry":       server.URL + "/artifactory/api/npm/" + repo,
				"api_url":        server.URL + "/artifactory",
				"repository":     repo,
				"discovery_mode": "artifactory_aql",
				"scope_id":       scopeID,
				"package_limit":  2,
				"version_limit":  20,
			}),
		})
		if res.State != sdk.ResultPartial {
			t.Fatalf("%s: State=%q, want partial due to AQL truncation", repo, res.State)
		}
		assertFactsDecodeAll(t, res.Facts)
		foundTruncWarning := false
		for _, f := range res.Facts {
			if f.Kind == FactKindWarning && mustPayloadString(t, f.Payload, "warning_code") == "package_limit_truncated" {
				foundTruncWarning = true
			}
		}
		if !foundTruncWarning {
			t.Fatalf("%s: expected package_limit_truncated warning fact", repo)
		}
	}
	if q, ok := lastQuery.Load().(string); !ok || !strings.Contains(q, ".limit(101)") {
		t.Fatalf("AQL query = %v, want .limit(101)", q)
	}
}

func TestF5ArtifactoryMavenSkipsMetadataAndChecksumSidecars(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/repositories/maven-local":
			writeHTTPTestBody(t, w, `{"key":"maven-local","rclass":"local","packageType":"maven"}`)
		case "/artifactory/api/search/aql":
			writeHTTPTestBody(t, w, `{
				"results": [
					{"repo":"maven-local","path":"com/acme/lib","name":"maven-metadata.xml","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"maven-metadata-local.xml","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.jar.sha1","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.jar.sha256","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.jar.sha512","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.jar.md5","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.jar.asc","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"unrelated-1.0.0.jar","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.jar","size":500,"sha256":"abc","modified":"2026-01-01T00:00:00Z"},
					{"repo":"maven-local","path":"com/acme/lib/1.0.0","name":"lib-1.0.0.pom","size":200,"sha256":"def","modified":"2026-01-01T00:00:00Z"}
				]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	const scopeID = "artifactory://jfrog.invalid/maven-local"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":       "jfrog",
			"ecosystem":      "maven",
			"registry":       server.URL + "/artifactory/maven-local",
			"api_url":        server.URL + "/artifactory",
			"repository":     "maven-local",
			"discovery_mode": "artifactory_aql",
			"scope_id":       scopeID,
		}),
	})
	if res.State != sdk.ResultComplete {
		t.Fatalf("State=%q, want complete", res.State)
	}
	assertFactsDecodeAll(t, res.Facts)
	var pkgs, arts []string
	for _, f := range res.Facts {
		switch f.Kind {
		case FactKindPackage:
			pkgs = append(pkgs, mustPayloadString(t, f.Payload, "package_id"))
		case FactKindPackageArtifact:
			arts = append(arts, mustPayloadString(t, f.Payload, "artifact_key"))
		}
	}
	if len(pkgs) != 1 || !strings.HasSuffix(pkgs[0], "/com.acme:lib") {
		t.Fatalf("packages = %v, want only com.acme:lib", pkgs)
	}
	slices.Sort(arts)
	wantArts := []string{
		"com/acme/lib/1.0.0/lib-1.0.0.jar",
		"com/acme/lib/1.0.0/lib-1.0.0.pom",
	}
	if !slices.Equal(arts, wantArts) {
		t.Fatalf("artifacts = %v, want %v", arts, wantArts)
	}
}

func TestF6VersionOrderEpochsDevAndMavenDottedQualifiers(t *testing.T) {
	t.Parallel()

	versions := []PackageVersionObservation{
		{Version: "1.0a1.dev0"},
		{Version: "5.6.2.Final"},
		{Version: "3.0.0"},
		{Version: "1.0a1"},
		{Version: "5.6.15.Final"},
		{Version: "1!1.0.0"},
	}
	sortVersionObservationsDesc(versions)
	got := make([]string, len(versions))
	for i, v := range versions {
		got[i] = v.Version
	}
	want := []string{
		"1!1.0.0",
		"5.6.15.Final",
		"5.6.2.Final",
		"3.0.0",
		"1.0a1",
		"1.0a1.dev0",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sorted versions = %v, want %v", got, want)
	}

	more := []PackageVersionObservation{
		{Version: "1.0.post1.dev0"},
		{Version: "1.0.post1"},
		{Version: "5.6.15.CR1"},
		{Version: "5.6.15.Final-SNAPSHOT"},
		{Version: "5.6.15.Final"},
		{Version: "1.0a1.dev1"},
		{Version: "1.0a1.dev0"},
		{Version: "1.0a1"},
	}
	sortVersionObservationsDesc(more)
	gotMore := make([]string, len(more))
	for i, v := range more {
		gotMore[i] = v.Version
	}
	wantMore := []string{
		"5.6.15.Final",
		"5.6.15.CR1",
		"5.6.15.Final-SNAPSHOT",
		"1.0.post1",
		"1.0.post1.dev0",
		"1.0a1",
		"1.0a1.dev1",
		"1.0a1.dev0",
	}
	if !slices.Equal(gotMore, wantMore) {
		t.Fatalf("sorted extra versions = %v, want %v", gotMore, wantMore)
	}

	// Invalid epochs and dev-vs-numeric prerelease ordering.
	for _, invalid := range []string{"!1.0.0", "-1!1.0.0", "abc!1.0.0"} {
		if parseVersionForSort(invalid).valid {
			t.Fatalf("parseVersionForSort(%q) = valid, want invalid", invalid)
		}
	}
	devVsNum := []PackageVersionObservation{
		{Version: "1.0.0-alpha.dev"},
		{Version: "1.0.0-alpha.1"},
	}
	sortVersionObservationsDesc(devVsNum)
	if devVsNum[0].Version != "1.0.0-alpha.1" || devVsNum[1].Version != "1.0.0-alpha.dev" {
		t.Fatalf("dev vs numeric order = %+v, want [1.0.0-alpha.1, 1.0.0-alpha.dev]", devVsNum)
	}

	// Maven Artifactory short-path and wrong-delimiter rejections.
	if n, _, _ := parseArtifactoryArtifactCoords(EcosystemMaven, "com/acme", "acme-1.0.jar"); n != "" {
		t.Fatalf("short maven path must be rejected, got %q", n)
	}
	if n, _, _ := parseArtifactoryArtifactCoords(EcosystemMaven, "com/acme/lib/1.0.0", "lib-1.0.00.jar"); n != "" {
		t.Fatalf("version-prefix mismatch must be rejected, got %q", n)
	}
	if n, _, _ := parseArtifactoryArtifactCoords(EcosystemMaven, "com/acme/lib/1.0.0", ""); n != "" {
		t.Fatalf("blank filename must be rejected, got %q", n)
	}
}

func TestF7NativeMultiPackagePyPILicenseSanitizationAndGitHubUnsupportedEcosystem(t *testing.T) {
	t.Parallel()

	multiNative := map[string]any{
		"provider":  "crates",
		"ecosystem": "cargo",
		"registry":  "https://crates.io",
		"scope_id":  "cargo://crates.io/serde",
		"packages":  []any{"serde", "tokio"},
	}
	_, err := ParseSettings(map[string]any{"targets": []any{multiNative}}, "collector-1", func(string) string { return "" })
	var cfgErr ConfigError
	if err == nil || !errors.As(err, &cfgErr) || cfgErr.FailureClass() != FailureInvalidConfig {
		t.Fatalf("ParseSettings(multi-package native) = %v, want ConfigError", err)
	}
	if _, err := (HTTPMetadataProvider{}).fetchNativeWithoutMetadataURL(context.Background(), FetchTarget{
		Base: TargetConfig{Ecosystem: EcosystemCargo, Packages: []string{"serde", "tokio"}},
	}); err == nil || !errors.As(err, &cfgErr) {
		t.Fatalf("fetchNativeWithoutMetadataURL(multi-package) = %v, want ConfigError", err)
	}
	if got := classifyFailure(configErrorf("bad config")); got.Class != FailureInvalidConfig || !got.Terminal {
		t.Fatalf("classifyFailure(ConfigError) = %+v, want terminal invalid_config", got)
	}

	exprLicenses := extractPyPILicenses(pypiInfo{
		LicenseExpression: "MIT (https://user:secret-tok@example.invalid/lic?token=secret)",
	})
	if len(exprLicenses) != 1 || strings.Contains(exprLicenses[0], "secret") {
		t.Fatalf("extractPyPILicenses(expression) = %v, want sanitized URL", exprLicenses)
	}
	rawLicenses := extractPyPILicenses(pypiInfo{
		License: "Apache-2.0 https://user:secret-tok@example.invalid/lic?api_key=secret",
	})
	if len(rawLicenses) != 1 || strings.Contains(rawLicenses[0], "secret") {
		t.Fatalf("extractPyPILicenses(license) = %v, want sanitized URL", rawLicenses)
	}

	ghUnsupported := map[string]any{
		"provider":       "github_packages",
		"ecosystem":      "gomod",
		"registry":       "https://proxy.golang.org",
		"namespace":      "acme-org",
		"discovery_mode": "github_packages",
		"scope_id":       "github://proxy.golang.org/acme-org",
	}
	if _, err := ParseSettings(map[string]any{"targets": []any{ghUnsupported}}, "collector-1", func(string) string { return "" }); err == nil || !errors.As(err, &cfgErr) {
		t.Fatalf("ParseSettings(unsupported github_packages ecosystem) = %v, want ConfigError", err)
	}
	if _, err := (HTTPMetadataProvider{}).fetchGitHubPackagesCatalog(context.Background(), FetchTarget{
		Base:          TargetConfig{Provider: "github_packages", Ecosystem: EcosystemGoModule, Namespace: "acme-org"},
		DiscoveryMode: DiscoveryModeGitHubPackages,
	}); err == nil || !errors.As(err, &cfgErr) {
		t.Fatalf("fetchGitHubPackagesCatalog(unsupported ecosystem) = %v, want ConfigError", err)
	}
}
