// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVersionOrderingSemverPEP440AndPrereleases(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	candidates := []PackageVersionObservation{
		{Version: "1.0.0-alpha.1", PublishedAt: t1},
		{Version: "1.0.0-alpha.2", PublishedAt: t1},
		{Version: "1.0.0-beta.1", PublishedAt: t1},
		{Version: "1.0.0-rc.1", PublishedAt: t1},
		{Version: "1.0.0-dev.0", PublishedAt: t1},
		{Version: "1.0.0", PublishedAt: t1},
		{Version: "1.0.0.post1", PublishedAt: t2},
		{Version: "1!0.1.0", PublishedAt: t1},
		{Version: "2.0.0+build5", PublishedAt: t1},
		{Version: "1.2.3a1", PublishedAt: t1},
		{Version: "1.2.3b2", PublishedAt: t1},
		{Version: "1.2.3rc1", PublishedAt: t1},
		{Version: "1.2.3.dev0", PublishedAt: t1},
		{Version: "v2.1.0", PublishedAt: t2},
		{Version: "custom-old", PublishedAt: t1},
		{Version: "custom-new", PublishedAt: t2},
		{Version: "0.5.0", Pinned: true, IsLatestTag: true},
	}

	selected, omitted := rankVersionsForBounding(candidates, 6)
	if len(selected) != 6 || omitted != len(candidates)-6 {
		t.Fatalf("rankVersionsForBounding() = %d kept / %d omitted, want 6 / %d", len(selected), omitted, len(candidates)-6)
	}
	// Latest-tag pinned 0.5.0 must survive even though higher versions exist.
	foundLatest := false
	for _, v := range selected {
		if v.Version == "0.5.0" && v.IsLatestTag {
			foundLatest = true
		}
	}
	if !foundLatest {
		t.Fatalf("pinned IsLatestTag version 0.5.0 dropped: %+v", selected)
	}

	if empty, om := rankVersionsForBounding(candidates, 0); empty != nil || om != len(candidates) {
		t.Fatalf("limit=0 = %v, %d; want nil, %d", empty, om, len(candidates))
	}
	if small, om := rankVersionsForBounding([]PackageVersionObservation{{Version: "1.0.0"}, {Version: "2.0.0"}}, 5); len(small) != 2 || om != 0 || small[0].Version != "2.0.0" {
		t.Fatalf("within limit = %+v, omitted=%d", small, om)
	}

	// Verify stage and prerelease precedence ordering directly.
	ordered := []PackageVersionObservation{
		{Version: "1.0.0-snapshot.1"},
		{Version: "1.0.0-dev"},
		{Version: "1.0.0-alpha.1"},
		{Version: "1.0.0-alpha.beta"},
		{Version: "1.0.0-1"},
		{Version: "1.0.0-beta.1"},
		{Version: "1.0.0-pre"},
		{Version: "1.0.0-c"},
		{Version: "1.0.0-rc.1"},
		{Version: "1.0.0"},
		{Version: "1.0.0.post1"},
		{Version: "1.0.0"},
	}
	sortVersionObservationsDesc(ordered)
	if ordered[0].Version != "1.0.0.post1" || ordered[len(ordered)-1].Version != "1.0.0-snapshot.1" {
		t.Fatalf("unexpected ordering extremes: %+v", ordered)
	}
	if got := parseVersionForSort("  "); got.valid {
		t.Fatal("blank version must parse invalid")
	}
	if got := parseVersionForSort("1.2..3"); got.valid {
		t.Fatal("empty dot segment must parse invalid")
	}
}

func TestSettingsAndAdditiveHelpersEdgeCases(t *testing.T) {
	t.Parallel()

	// NPMLicense arrays & object variants + maintainer sanitization
	licenses := extractNPMLicenses(map[string]any{"type": "Apache-2.0"}, []any{
		"MIT",
		map[string]any{"type": "BSD-3-Clause"},
	})
	if len(licenses) != 3 {
		t.Fatalf("extractNPMLicenses() = %v, want 3 entries", licenses)
	}
	maintainers := extractNPMMaintainers([]any{
		"alice <alice@example.invalid>",
		map[string]any{"name": "bob (bob@example.invalid)"},
		"user@example.invalid",
		"  alice  ",
		"",
	})
	if len(maintainers) != 2 || maintainers[0] != "alice" || maintainers[1] != "bob" {
		t.Fatalf("extractNPMMaintainers() = %v, want [alice bob]", maintainers)
	}
	if extractNPMMaintainers(nil) != nil {
		t.Fatal("extractNPMMaintainers(nil) must return nil")
	}

	// PyPI single-line license fallback and primaryVulnerabilityAlias fallback
	if got := extractPyPILicenses(pypiInfo{License: "MIT"}); len(got) != 1 || got[0] != "MIT" {
		t.Fatalf("extractPyPILicenses() = %v, want [MIT]", got)
	}
	if got := primaryVulnerabilityAlias([]string{"", "OSV-2025-1", "CVE-2025-9999"}); got != "CVE-2025-9999" {
		t.Fatalf("primaryVulnerabilityAlias() = %q, want CVE", got)
	}
	if got := primaryVulnerabilityAlias([]string{"OSV-2025-1"}); got != "OSV-2025-1" {
		t.Fatalf("primaryVulnerabilityAlias() fallback = %q", got)
	}

	// Config validation edges
	baseCfg := func() map[string]any {
		return map[string]any{
			"targets": []any{validTargetConfig()},
		}
	}
	conflictingLimits := baseCfg()
	conflictingLimits["limits"] = map[string]any{
		"maxRecordsPerClaim":    10,
		"max_records_per_claim": 20,
	}
	if _, err := ParseSettings(conflictingLimits, "collector-1", func(string) string { return "" }); err == nil {
		t.Fatal("ParseSettings must reject conflicting camelCase/snake_case limits")
	}
	badAuthTarget := validTargetConfig()
	badAuthTarget["auth_mode"] = "oauth2"
	if _, err := ParseSettings(map[string]any{"targets": []any{badAuthTarget}}, "collector-1", func(string) string { return "" }); err == nil {
		t.Fatal("ParseSettings must reject unsupported auth_mode")
	}
	badDiscTarget := validTargetConfig()
	badDiscTarget["discovery_mode"] = "magic"
	if _, err := ParseSettings(map[string]any{"targets": []any{badDiscTarget}}, "collector-1", func(string) string { return "" }); err == nil {
		t.Fatal("ParseSettings must reject unsupported discovery_mode")
	}
	blankToken := baseCfg()
	blankToken["host_github_app_token"] = map[string]any{"token": "  ", "scope_id": "x"}
	if _, err := ParseSettings(blankToken, "collector-1", func(string) string { return "" }); err == nil {
		t.Fatal("ParseSettings must reject blank host_github_app_token token")
	}
	blankTokenScope := baseCfg()
	blankTokenScope["host_github_app_token"] = map[string]any{"token": "tok", "scope_id": "  "}
	if _, err := ParseSettings(blankTokenScope, "collector-1", func(string) string { return "" }); err == nil {
		t.Fatal("ParseSettings must reject blank host_github_app_token scope_id")
	}

	// Handler rejects auth_mode=host_minted if target scope has no matching host token (e.g. derived-enabled config)
	targetHostMinted := validTargetConfig()
	targetHostMinted["auth_mode"] = "host_minted"
	if err := validateTargetAuthForClaim(FetchTarget{Base: TargetConfig{ScopeID: "s1"}, AuthMode: "host_minted"}, nil); err == nil {
		t.Fatal("validateTargetAuthForClaim must fail without token")
	}
}

func TestLiveFetchersEdgePathsAndErrors(t *testing.T) {
	t.Parallel()

	// NPM & PyPI native fetch without explicit metadata_url + NuGet missing service base + error mapping
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/left-pad":
			writeHTTPTestBody(t, w, `{"name":"left-pad","versions":{"1.3.0":{"dist":{"tarball":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}}`)
		case "/pypi/requests/json":
			writeHTTPTestBody(t, w, `{"info":{"name":"requests","version":"2.32.0"},"releases":{"2.32.0":[]}}`)
		case "/bad-nuget/v3/index.json":
			writeHTTPTestBody(t, w, `{"resources":[]}`)
		case "/rate-limited":
			w.Header().Set("Retry-After", "12")
			http.Error(w, "slow down", http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	provider := HTTPMetadataProvider{Client: server.Client()}

	docNPM, err := provider.FetchMetadata(context.Background(), FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNPM, Packages: []string{"left-pad"}},
		RegistryURL: server.URL,
	})
	if err != nil || !strings.Contains(string(docNPM.Body), "left-pad") {
		t.Fatalf("NPM native fetch = %v, %s", err, docNPM.Body)
	}
	docPyPI, err := provider.FetchMetadata(context.Background(), FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemPyPI, Packages: []string{"requests"}},
		RegistryURL: server.URL + "/pypi",
	})
	if err != nil || !strings.Contains(string(docPyPI.Body), "requests") {
		t.Fatalf("PyPI native fetch = %v, %s", err, docPyPI.Body)
	}
	if _, err := provider.FetchMetadata(context.Background(), FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNuGet, Packages: []string{"pkg"}},
		RegistryURL: server.URL + "/bad-nuget",
	}); err == nil {
		t.Fatal("NuGet missing RegistrationsBaseUrl must error")
	}
	if _, _, _, err := provider.doRequest(context.Background(), FetchTarget{}, http.MethodGet, server.URL+"/rate-limited", "", "", nil); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429 error = %v, want ErrRateLimited", err)
	}
	if got := findNuGetRegistrationsBase([]nugetServiceResource{{Type: "RegistrationsBaseUrl/custom", ID: "https://example.invalid/reg"}}); got != "https://example.invalid/reg" {
		t.Fatalf("findNuGetRegistrationsBase fallback = %q", got)
	}
	if got := escapeGoModulePath("Example.com/Upper/Mod"); got != "!example.com/!upper/!mod" {
		t.Fatalf("escapeGoModulePath = %q", got)
	}
	if got := cargoDownloadURL("https://crates.io", "serde", "1.0.0", "https://static.crates.io/crates/serde/serde-1.0.0.crate"); !strings.HasPrefix(got, "https://static.crates.io") {
		t.Fatalf("cargoDownloadURL(abs) = %q", got)
	}
	if got := cargoDownloadURL("", "serde", "1.0.0", "/dl"); got != "" {
		t.Fatalf("cargoDownloadURL(empty reg) = %q", got)
	}
	if got := cargoDownloadURL("https://crates.io", "serde", "1.0.0", "dl/crate"); got != "https://crates.io/dl/crate" {
		t.Fatalf("cargoDownloadURL(rel) = %q", got)
	}
	if _, _, _, err := provider.doRequest(context.Background(), FetchTarget{}, http.MethodGet, "", "", "", nil); err == nil {
		t.Fatal("doRequest blank URL must fail")
	}
	if _, _, _, err := provider.doRequest(context.Background(), FetchTarget{}, http.MethodGet, "http://[::1", "", "", nil); err == nil {
		t.Fatal("doRequest invalid URL must fail")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := provider.doRequest(canceledCtx, FetchTarget{}, http.MethodGet, server.URL+"/left-pad", "", "", nil); err == nil {
		t.Fatal("doRequest canceled context must fail")
	}
	if got := registryBaseURL(FetchTarget{}, "https://fallback.invalid"); got != "https://fallback.invalid" {
		t.Fatalf("registryBaseURL(empty) = %q", got)
	}
	if got := registryBaseURL(FetchTarget{RegistryURL: "proxy.example.invalid"}, "https://fallback.invalid"); got != "https://proxy.example.invalid" {
		t.Fatalf("registryBaseURL(schemeless) = %q", got)
	}
	if got := targetVersionLimit(FetchTarget{Base: TargetConfig{VersionLimit: 7}}); got != 7 {
		t.Fatalf("targetVersionLimit = %d, want 7", got)
	}
	if got := targetPackageLimit(FetchTarget{Base: TargetConfig{PackageLimit: 9}}); got != 9 {
		t.Fatalf("targetPackageLimit = %d, want 9", got)
	}
	if got := pathJoinURL("://bad url", "/v3/index.json"); !strings.HasSuffix(got, "v3/index.json") {
		t.Fatalf("pathJoinURL fallback = %q", got)
	}
}

func TestLiveFetchersValidationErrorsAndFallbacks(t *testing.T) {
	t.Parallel()

	badServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gomod/example.com/bad/@v/list":
			writeHTTPTestBody(t, w, "v1.0.0\n\nv1.0.0\nv2.0.0\nv0.5.0\n")
		case "/gomod/example.com/bad/@latest":
			writeHTTPTestBody(t, w, `{"Version":"v2.1.0","Time":"2026-02-01T00:00:00Z"}`)
		case "/gomod/example.com/bad/@v/v2.1.0.info":
			writeHTTPTestBody(t, w, `{}`)
		case "/maven-bad/com/acme/widget/maven-metadata.xml":
			writeHTTPTestBody(t, w, `<broken`)
		case "/maven-good/com/acme/widget/maven-metadata.xml":
			writeHTTPTestBody(t, w, `<metadata><versioning><release>1.0.0</release><versions><version>1.0.0</version></versions></versioning></metadata>`)
		case "/nuget-bad/v3/index.json":
			writeHTTPTestBody(t, w, `not-json`)
		case "/cargo-bad/api/v1/crates/badjson":
			writeHTTPTestBody(t, w, `{`)
		case "/gems-bad/api/v1/gems/badjson.json":
			writeHTTPTestBody(t, w, `{`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer badServer.Close()

	provider := HTTPMetadataProvider{Client: badServer.Client()}
	ctx := context.Background()

	// Missing required package / group fields across native fetchers
	for _, target := range []FetchTarget{
		{Base: TargetConfig{Ecosystem: EcosystemGoModule}},
		{Base: TargetConfig{Ecosystem: EcosystemMaven}},
		{Base: TargetConfig{Ecosystem: EcosystemMaven, Packages: []string{"only-artifact"}}},
		{Base: TargetConfig{Ecosystem: EcosystemNuGet}},
		{Base: TargetConfig{Ecosystem: EcosystemCargo}},
		{Base: TargetConfig{Ecosystem: EcosystemRubyGems}},
		{Base: TargetConfig{Ecosystem: EcosystemNPM}},
		{Base: TargetConfig{Ecosystem: EcosystemPyPI}},
		{Base: TargetConfig{Ecosystem: EcosystemComposer, Packages: []string{"vendor/pkg"}}},
	} {
		if _, err := provider.fetchNativeWithoutMetadataURL(ctx, target); err == nil {
			t.Fatalf("expected error for invalid native target %+v", target.Base)
		}
	}

	// GoProxy with /@latest adding a new pinned version and skipped overflow versions
	goDoc, err := provider.fetchGoProxyMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemGoModule, Packages: []string{"example.com/bad"}, VersionLimit: 2},
		RegistryURL: badServer.URL + "/gomod",
	})
	if err != nil {
		t.Fatalf("fetchGoProxyMetadata() error = %v", err)
	}
	if !strings.Contains(string(goDoc.Body), `"v2.1.0"`) {
		t.Fatalf("expected @latest v2.1.0 in goproxy bundle: %s", goDoc.Body)
	}

	// Maven colon-syntax + POM 404 still succeeds + broken XML fails
	mvnDoc, err := provider.fetchMavenMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemMaven, Packages: []string{"com.acme:widget"}},
		RegistryURL: badServer.URL + "/maven-good",
	})
	if err != nil || !strings.Contains(string(mvnDoc.Body), `"1.0.0"`) {
		t.Fatalf("fetchMavenMetadata(group:artifact) = %v, %s", err, mvnDoc.Body)
	}
	if _, err := provider.fetchMavenMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemMaven, Namespace: "com.acme", Packages: []string{"widget"}},
		RegistryURL: badServer.URL + "/maven-bad",
	}); err == nil {
		t.Fatal("broken maven-metadata.xml must fail")
	}
	if _, err := provider.fetchMavenMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemMaven, Namespace: "com.acme", Packages: []string{"missing"}},
		RegistryURL: badServer.URL + "/maven-bad",
	}); err == nil {
		t.Fatal("missing maven-metadata.xml must fail")
	}

	// NuGet bad JSON & 404 errors
	if _, err := provider.fetchNuGetMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNuGet, Packages: []string{"pkg"}},
		RegistryURL: badServer.URL + "/nuget-bad/v3/index.json",
	}); err == nil {
		t.Fatal("invalid nuget service JSON must fail")
	}
	if _, err := provider.fetchNuGetMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNuGet, Packages: []string{"pkg"}},
		RegistryURL: badServer.URL + "/missing-nuget",
	}); err == nil {
		t.Fatal("missing nuget service index must fail")
	}

	// Cargo & RubyGems bad JSON and 404 errors
	if _, err := provider.fetchCargoMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemCargo, Packages: []string{"badjson"}},
		RegistryURL: badServer.URL + "/cargo-bad",
	}); err == nil {
		t.Fatal("invalid cargo JSON must fail")
	}
	if _, err := provider.fetchCargoMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemCargo, Packages: []string{"missing"}},
		RegistryURL: badServer.URL + "/cargo-bad",
	}); err == nil {
		t.Fatal("404 cargo must fail")
	}
	if _, err := provider.fetchRubyGemsMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemRubyGems, Packages: []string{"badjson"}},
		RegistryURL: badServer.URL + "/gems-bad",
	}); err == nil {
		t.Fatal("invalid rubygems JSON must fail")
	}
	if _, err := provider.fetchRubyGemsMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemRubyGems, Packages: []string{"missing"}},
		RegistryURL: badServer.URL + "/gems-bad",
	}); err == nil {
		t.Fatal("404 rubygems must fail")
	}
}

func TestVersionOrderAndParsersNegativeInputs(t *testing.T) {
	t.Parallel()

	// Exercise compareVersionObservationsDesc valid vs invalid, publish time & raw tie-breakers, pinned overflow
	tOld := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	tNew := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	pinned := []PackageVersionObservation{
		{Version: "1.0.0", Pinned: true},
		{Version: "0.9.0", Pinned: true, IsLatestTag: true},
		{Version: "alpha-only", PublishedAt: tOld},
		{Version: "beta-only", PublishedAt: tNew},
		{Version: "same-ts-a", PublishedAt: tNew},
		{Version: "same-ts-b", PublishedAt: tNew},
		{Version: "1.0.0-alpha.1.0"},
		{Version: "1.0.0-custom"},
	}
	kept, omitted := rankVersionsForBounding(pinned, 1)
	if len(kept) != 1 || kept[0].Version != "0.9.0" || omitted != len(pinned)-1 {
		t.Fatalf("pinned overflow kept=%+v omitted=%d", kept, omitted)
	}
	if compareVersionObservationsDesc(PackageVersionObservation{Version: "beta-only", PublishedAt: tNew}, PackageVersionObservation{Version: "alpha-only", PublishedAt: tOld}) >= 0 {
		t.Fatal("expected newer publish time to win for non-semver")
	}
	if compareVersionObservationsDesc(PackageVersionObservation{Version: "same-ts-b", PublishedAt: tNew}, PackageVersionObservation{Version: "same-ts-a", PublishedAt: tNew}) >= 0 {
		t.Fatal("expected higher raw string to win on tie")
	}
	if compareVersionObservationsDesc(PackageVersionObservation{Version: "same"}, PackageVersionObservation{Version: "same"}) != 0 {
		t.Fatal("equal versions must compare 0")
	}
	if split, suffix := splitPEPSuffix("1.0.0.post1"); split != "1.0.0" || suffix != "post1" {
		t.Fatalf("splitPEPSuffix(.post1) = %q, %q", split, suffix)
	}
	if isDigitsOrDots("") || isDigitsOrDots("1.2.") || isDigitsOrDots("1.x") {
		t.Fatal("isDigitsOrDots invalid cases must return false")
	}
	if classifyStageRank(nil) != 0 {
		t.Fatal("classifyStageRank(nil) must return 0")
	}
	if prereleaseWordRank("customword") != 0 {
		t.Fatal("prereleaseWordRank(customword) must return 0")
	}

	// Exercise Cargo, RubyGems, GoMod, Maven, NuGet parser error/skip paths
	badCargoCtx := MetadataParserContext{Ecosystem: EcosystemCargo, Registry: "crates.io", ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c"}
	if _, err := ParseCargoPackageMetadata(MetadataParserContext{Ecosystem: EcosystemNPM}, []byte(`{}`)); err == nil {
		t.Fatal("wrong ecosystem cargo parser must fail")
	}
	if _, err := ParseCargoPackageMetadata(badCargoCtx, []byte(`{`)); err == nil {
		t.Fatal("bad cargo JSON must fail")
	}
	if _, err := ParseCargoPackageMetadata(badCargoCtx, []byte(`{"crate":{"id":""}}`)); err == nil {
		t.Fatal("blank crate id must fail")
	}
	cargoEdge, err := ParseCargoPackageMetadata(badCargoCtx, []byte(`{
		"crate":{"id":"edge","max_version":"1.0.0"},
		"versions":[
			{"num":""},
			{"num":"1.0.0","dl_path":""}
		],
		"version_dependencies":{"1.0.0":[{"crate_id":"","req":"^1"},{"crate_id":"dep-a","req":"^2"}]}
	}`))
	if err != nil || len(cargoEdge.Versions) != 1 || len(cargoEdge.Dependencies) != 1 || len(cargoEdge.Artifacts) != 0 {
		t.Fatalf("cargo edge parse = %+v, err=%v", cargoEdge, err)
	}

	badGemCtx := MetadataParserContext{Ecosystem: EcosystemRubyGems, Registry: "rubygems.org", ScopeID: "s", GenerationID: "g", CollectorInstanceID: "c"}
	if _, err := ParseRubyGemsPackageMetadata(MetadataParserContext{Ecosystem: EcosystemNPM}, []byte(`{}`)); err == nil {
		t.Fatal("wrong ecosystem rubygems parser must fail")
	}
	if _, err := ParseRubyGemsPackageMetadata(badGemCtx, []byte(`{`)); err == nil {
		t.Fatal("bad rubygems JSON must fail")
	}
	if _, err := ParseRubyGemsPackageMetadata(badGemCtx, []byte(`{"name":""}`)); err == nil {
		t.Fatal("blank gem name must fail")
	}
	gemEdge, err := ParseRubyGemsPackageMetadata(badGemCtx, []byte(`{
		"gem":{"name":"edge-gem","version":"1.0.0","dependencies":{"runtime":[{"name":""}],"development":[{"name":""},{"name":"rake","requirements":"~> 13.0"}]}},
		"versions":[{"number":""},{"number":"1.0.0","sha":""},{"number":"1.0.0"}]
	}`))
	if err != nil || len(gemEdge.Versions) != 1 || len(gemEdge.Dependencies) != 1 {
		t.Fatalf("gem edge parse = %+v, err=%v", gemEdge, err)
	}
	if rubyGemsArtifactURL("", "edge-gem", "1.0.0") != "" {
		t.Fatal("rubyGemsArtifactURL empty registry must return empty")
	}
}
