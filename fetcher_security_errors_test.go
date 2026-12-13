// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestF1NuGetCrossHostNeverReceivesCredentials(t *testing.T) {
	t.Parallel()

	const bearerSecret = "nuget-bearer-canary-f1"
	const basicPass = "nuget-basic-pass-f1"

	var externalAuthHeaders atomic.Int32
	externalServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			externalAuthHeaders.Add(1)
		}
		switch r.URL.Path {
		case "/ext-reg/acme.pkg/index.json":
			writeHTTPTestBody(t, w, `{"items":[{"@id":"`+"http://"+r.Host+`/ext-reg/acme.pkg/page/1.json","lower":"1.0.0","upper":"1.0.0"}]}`)
		case "/ext-reg/acme.pkg/page/1.json":
			writeHTTPTestBody(t, w, `{"items":[{"catalogEntry":{"id":"Acme.Pkg","version":"1.0.0","listed":true,"published":"2026-01-01T00:00:00Z"}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer externalServer.Close()

	var primaryBearerSeen, primaryBasicSeen atomic.Int32
	var primaryServer *httptest.Server
	primaryServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+bearerSecret {
			primaryBearerSeen.Add(1)
		}
		if u, p, ok := r.BasicAuth(); ok && u == "scanner" && p == basicPass {
			primaryBasicSeen.Add(1)
		}
		switch r.URL.Path {
		case "/cross-reg/v3/index.json":
			writeHTTPTestBody(t, w, `{"resources":[{"@id":"`+externalServer.URL+`/ext-reg/","@type":"RegistrationsBaseUrl/3.6.0"}]}`)
		case "/cross-page/v3/index.json":
			writeHTTPTestBody(t, w, `{"resources":[{"@id":"`+primaryServer.URL+`/local-reg/","@type":"RegistrationsBaseUrl/3.6.0"}]}`)
		case "/local-reg/acme.pkg/index.json":
			writeHTTPTestBody(t, w, `{"items":[{"@id":"`+externalServer.URL+`/ext-reg/acme.pkg/page/1.json","lower":"1.0.0","upper":"1.0.0"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer primaryServer.Close()

	provider := HTTPMetadataProvider{Client: primaryServer.Client()}
	ctx := context.Background()

	// Cross-host RegistrationsBaseUrl with Bearer auth must never send Authorization externally.
	if _, err := provider.fetchNuGetMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNuGet, Packages: []string{"Acme.Pkg"}},
		RegistryURL: primaryServer.URL + "/cross-reg",
		BearerToken: bearerSecret,
	}); err != nil {
		t.Fatalf("cross-host RegistrationsBaseUrl error = %v", err)
	}
	if primaryBearerSeen.Load() == 0 {
		t.Fatal("primary host did not receive Bearer auth")
	}
	if externalAuthHeaders.Load() != 0 {
		t.Fatalf("external host received Authorization %d times on cross-host RegistrationsBaseUrl", externalAuthHeaders.Load())
	}

	// Cross-host page.ID with Basic auth must never send Authorization externally.
	if _, err := provider.fetchNuGetMetadata(ctx, FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNuGet, Packages: []string{"Acme.Pkg"}},
		RegistryURL: primaryServer.URL + "/cross-page",
		Username:    "scanner",
		Password:    basicPass,
	}); err != nil {
		t.Fatalf("cross-host page.ID error = %v", err)
	}
	if primaryBasicSeen.Load() == 0 {
		t.Fatal("primary host did not receive Basic auth")
	}
	if externalAuthHeaders.Load() != 0 {
		t.Fatalf("external host received Authorization %d times on cross-host page.ID", externalAuthHeaders.Load())
	}

	// Scheme downgrade from HTTPS to HTTP on the same host must also block credentials.
	httpReqURL, err := url.Parse("http://feed.example.invalid/v3/reg/index.json")
	if err != nil {
		t.Fatalf("url.Parse error = %v", err)
	}
	if shouldAttachCredentials(FetchTarget{RegistryURL: "https://feed.example.invalid"}, httpReqURL) {
		t.Fatal("HTTPS->HTTP downgrade must not attach credentials")
	}
	if shouldAttachCredentials(FetchTarget{}, nil) {
		t.Fatal("nil request URL must not attach credentials")
	}
	for _, tc := range []struct {
		target FetchTarget
		want   string
	}{
		{FetchTarget{DiscoveryMode: DiscoveryModeCatalog, Base: TargetConfig{Provider: "jfrog"}, APIURL: "https://jfrog.invalid/artifactory"}, "https://jfrog.invalid/artifactory"},
		{FetchTarget{MetadataURL: "https://meta.invalid/pkg"}, "https://meta.invalid/pkg"},
		{FetchTarget{APIURL: "https://api.invalid"}, "https://api.invalid"},
		{FetchTarget{Base: TargetConfig{Ecosystem: EcosystemNPM}}, "https://registry.npmjs.org"},
		{FetchTarget{Base: TargetConfig{Ecosystem: EcosystemPyPI}}, "https://pypi.org/pypi"},
		{FetchTarget{Base: TargetConfig{Ecosystem: EcosystemGeneric}}, ""},
	} {
		if got := configuredCredentialBaseURL(tc.target); got != tc.want {
			t.Fatalf("configuredCredentialBaseURL(%+v) = %q, want %q", tc.target, got, tc.want)
		}
	}
	if shouldAbortSecondaryFetch(context.Background(), nil) {
		t.Fatal("nil error must not abort secondary fetch")
	}
	if !shouldAbortSecondaryFetch(context.Background(), context.DeadlineExceeded) {
		t.Fatal("DeadlineExceeded must abort secondary fetch")
	}
	if shouldAbortSecondaryFetch(context.Background(), newMetadataTooLargeError(10)) {
		t.Fatal("metadataTooLargeError must degrade to warning")
	}
	if !shouldAbortSecondaryFetch(context.Background(), errors.New("unexpected io error")) {
		t.Fatal("unknown transport error must abort secondary fetch")
	}
	if w := secondaryFetchWarning("k", "subj", newMetadataTooLargeError(10)); w.WarningCode != warningCodeSecondaryFetchFailed {
		t.Fatalf("secondaryFetchWarning(oversize) = %+v", w)
	}
}

func TestF2SecondaryFetchErrorsNeverSilentlyReturnComplete(t *testing.T) {
	t.Parallel()

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gomod-500/example.com/mod/@v/list", "/gomod-404/example.com/mod/@v/list", "/gomod-slow/example.com/mod/@v/list":
			writeHTTPTestBody(t, w, "v1.0.0\n")
		case "/gomod-500/example.com/mod/@latest", "/gomod-404/example.com/mod/@latest", "/gomod-slow/example.com/mod/@latest":
			writeHTTPTestBody(t, w, `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`)
		case "/gomod-500/example.com/mod/@v/v1.0.0.info", "/gomod-404/example.com/mod/@v/v1.0.0.info", "/gomod-slow/example.com/mod/@v/v1.0.0.info":
			writeHTTPTestBody(t, w, `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`)
		case "/gomod-500/example.com/mod/@v/v1.0.0.mod":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/gomod-404/example.com/mod/@v/v1.0.0.mod":
			http.NotFound(w, r)
		case "/gomod-slow/example.com/mod/@v/v1.0.0.mod":
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		case "/maven-500/com/acme/lib/maven-metadata.xml", "/maven-404/com/acme/lib/maven-metadata.xml":
			writeHTTPTestBody(t, w, `<metadata><groupId>com.acme</groupId><artifactId>lib</artifactId><versioning><release>1.0.0</release><versions><version>1.0.0</version></versions></versioning></metadata>`)
		case "/maven-500/com/acme/lib/1.0.0/lib-1.0.0.pom":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/maven-404/com/acme/lib/1.0.0/lib-1.0.0.pom":
			http.NotFound(w, r)
		case "/nuget-500/v3/index.json":
			writeHTTPTestBody(t, w, `{"resources":[{"@id":"`+server.URL+`/nuget-500/reg/","@type":"RegistrationsBaseUrl/3.6.0"}]}`)
		case "/nuget-500/reg/pkg/index.json":
			writeHTTPTestBody(t, w, `{"items":[{"@id":"`+server.URL+`/nuget-500/reg/pkg/page1.json","lower":"1.0.0","upper":"1.0.0"}]}`)
		case "/nuget-500/reg/pkg/page1.json":
			http.Error(w, "boom", http.StatusServiceUnavailable)
		case "/nuget-404/v3/index.json":
			writeHTTPTestBody(t, w, `{"resources":[{"@id":"`+server.URL+`/nuget-404/reg/","@type":"RegistrationsBaseUrl/3.6.0"}]}`)
		case "/nuget-404/reg/pkg/index.json":
			writeHTTPTestBody(t, w, `{"items":[{"@id":"`+server.URL+`/nuget-404/reg/pkg/page1.json","lower":"1.0.0","upper":"1.0.0"}]}`)
		case "/nuget-404/reg/pkg/page1.json":
			http.NotFound(w, r)
		case "/cargo-500/api/v1/crates/demo", "/cargo-404/api/v1/crates/demo":
			writeHTTPTestBody(t, w, `{"crate":{"id":"demo","max_version":"1.0.0"},"versions":[{"num":"1.0.0","created_at":"2026-01-01T00:00:00Z"}]}`)
		case "/cargo-500/api/v1/crates/demo/1.0.0/dependencies":
			http.Error(w, "boom", http.StatusBadGateway)
		case "/cargo-404/api/v1/crates/demo/1.0.0/dependencies":
			http.NotFound(w, r)
		case "/gems-500/api/v1/gems/demo.json", "/gems-404/api/v1/gems/demo.json":
			writeHTTPTestBody(t, w, `{"name":"demo","version":"1.0.0"}`)
		case "/gems-500/api/v1/versions/demo.json":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/gems-404/api/v1/versions/demo.json":
			http.NotFound(w, r)
		case "/gh-500/orgs/acme/packages", "/gh-badjson/orgs/acme/packages":
			writeHTTPTestBody(t, w, `[{"name":"pkg1","package_type":"npm"}]`)
		case "/gh-500/orgs/acme/packages/npm/pkg1/versions":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/gh-badjson/orgs/acme/packages/npm/pkg1/versions":
			writeHTTPTestBody(t, w, `{not-json`)
		case "/art-500/api/repositories/npm-local":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/art-404/api/repositories/npm-local":
			http.NotFound(w, r)
		case "/art-404/api/search/aql", "/art-500/api/search/aql":
			writeHTTPTestBody(t, w, `{"results":[{"repo":"npm-local","path":"alpha/-","name":"alpha-1.0.0.tgz","modified":"2026-01-01T00:00:00Z"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return now },
	}
	runClaim := func(scopeID string, target map[string]any) sdk.Result {
		return handler.Handle(context.Background(), Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           testClaim(scopeID),
			Contract:        Contract(),
			Config:          testConfig(target),
		})
	}
	assertRetryable := func(t *testing.T, name string, res sdk.Result) {
		t.Helper()
		if res.State != sdk.ResultRetryable {
			t.Fatalf("%s: State=%q, want retryable (statuses=%+v)", name, res.State, res.Statuses)
		}
	}
	assertPartialWithWarning := func(t *testing.T, name string, res sdk.Result) {
		t.Helper()
		if res.State != sdk.ResultPartial {
			t.Fatalf("%s: State=%q, want partial (statuses=%+v)", name, res.State, res.Statuses)
		}
		assertFactsDecodeAll(t, res.Facts)
		hasWarning := false
		for _, f := range res.Facts {
			if f.Kind == FactKindWarning {
				hasWarning = true
			}
		}
		if !hasWarning {
			t.Fatalf("%s: expected warning fact in partial result", name)
		}
	}

	// Go module .mod 500 -> retryable; .mod 404 -> partial + no bogus artifact (Fetched=false)
	assertRetryable(t, "gomod .mod 500", runClaim("gomod://proxy/example.com/mod", map[string]any{
		"provider": "goproxy", "ecosystem": "gomod", "registry": server.URL + "/gomod-500",
		"scope_id": "gomod://proxy/example.com/mod", "packages": []any{"example.com/mod"},
	}))
	go404 := runClaim("gomod://proxy/example.com/mod", map[string]any{
		"provider": "goproxy", "ecosystem": "gomod", "registry": server.URL + "/gomod-404",
		"scope_id": "gomod://proxy/example.com/mod", "packages": []any{"example.com/mod"},
	})
	assertPartialWithWarning(t, "gomod .mod 404", go404)
	for _, f := range go404.Facts {
		if f.Kind == FactKindPackageArtifact {
			t.Fatalf("gomod .mod 404 must not set Fetched=true / emit artifact fact, got %+v", f)
		}
	}

	// Go module .mod hitting claim lease deadline must return retryable claim_deadline_exceeded with zero facts.
	deadlineClaim := testClaim("gomod://proxy/example.com/mod")
	deadlineClaim.Deadline = now.Add(60 * time.Millisecond)
	deadlineRes := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           deadlineClaim,
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider": "goproxy", "ecosystem": "gomod", "registry": server.URL + "/gomod-slow",
			"scope_id": "gomod://proxy/example.com/mod", "packages": []any{"example.com/mod"},
		}),
	})
	if deadlineRes.State != sdk.ResultRetryable || len(deadlineRes.Statuses) != 1 || deadlineRes.Statuses[0].FailureClass != FailureClaimDeadline || len(deadlineRes.Facts) != 0 {
		t.Fatalf("deadlineRes = %q / %+v / facts=%d, want retryable %q with 0 facts", deadlineRes.State, deadlineRes.Statuses, len(deadlineRes.Facts), FailureClaimDeadline)
	}

	// Maven POM 500 -> retryable; 404 -> partial
	assertRetryable(t, "maven pom 500", runClaim("maven://repo/com.acme:lib", map[string]any{
		"provider": "maven", "ecosystem": "maven", "registry": server.URL + "/maven-500",
		"namespace": "com.acme", "scope_id": "maven://repo/com.acme:lib", "packages": []any{"lib"},
	}))
	assertPartialWithWarning(t, "maven pom 404", runClaim("maven://repo/com.acme:lib", map[string]any{
		"provider": "maven", "ecosystem": "maven", "registry": server.URL + "/maven-404",
		"namespace": "com.acme", "scope_id": "maven://repo/com.acme:lib", "packages": []any{"lib"},
	}))

	// NuGet page 503 -> retryable; 404 -> partial
	assertRetryable(t, "nuget page 503", runClaim("nuget://feed/pkg", map[string]any{
		"provider": "nuget", "ecosystem": "nuget", "registry": server.URL + "/nuget-500",
		"scope_id": "nuget://feed/pkg", "packages": []any{"pkg"},
	}))
	assertPartialWithWarning(t, "nuget page 404", runClaim("nuget://feed/pkg", map[string]any{
		"provider": "nuget", "ecosystem": "nuget", "registry": server.URL + "/nuget-404",
		"scope_id": "nuget://feed/pkg", "packages": []any{"pkg"},
	}))

	// Cargo deps 502 -> retryable; 404 -> partial
	assertRetryable(t, "cargo deps 502", runClaim("cargo://crates/demo", map[string]any{
		"provider": "crates", "ecosystem": "cargo", "registry": server.URL + "/cargo-500",
		"scope_id": "cargo://crates/demo", "packages": []any{"demo"},
	}))
	assertPartialWithWarning(t, "cargo deps 404", runClaim("cargo://crates/demo", map[string]any{
		"provider": "crates", "ecosystem": "cargo", "registry": server.URL + "/cargo-404",
		"scope_id": "cargo://crates/demo", "packages": []any{"demo"},
	}))

	// RubyGems versions 500 -> retryable; 404 -> partial
	assertRetryable(t, "rubygems versions 500", runClaim("rubygems://gems/demo", map[string]any{
		"provider": "rubygems", "ecosystem": "rubygems", "registry": server.URL + "/gems-500",
		"scope_id": "rubygems://gems/demo", "packages": []any{"demo"},
	}))
	assertPartialWithWarning(t, "rubygems versions 404", runClaim("rubygems://gems/demo", map[string]any{
		"provider": "rubygems", "ecosystem": "rubygems", "registry": server.URL + "/gems-404",
		"scope_id": "rubygems://gems/demo", "packages": []any{"demo"},
	}))

	// GitHub Packages versions 500 -> retryable; malformed JSON -> partial
	assertRetryable(t, "github versions 500", runClaim("github://npm.pkg.github.com/acme", map[string]any{
		"provider": "github_packages", "ecosystem": "npm", "registry": "https://npm.pkg.github.com",
		"api_url": server.URL + "/gh-500", "namespace": "acme", "discovery_mode": "github_packages",
		"scope_id": "github://npm.pkg.github.com/acme",
	}))
	assertPartialWithWarning(t, "github versions bad JSON", runClaim("github://npm.pkg.github.com/acme", map[string]any{
		"provider": "github_packages", "ecosystem": "npm", "registry": "https://npm.pkg.github.com",
		"api_url": server.URL + "/gh-badjson", "namespace": "acme", "discovery_mode": "github_packages",
		"scope_id": "github://npm.pkg.github.com/acme",
	}))

	// Artifactory repo info 500 -> retryable; 404 -> partial
	assertRetryable(t, "artifactory repo info 500", runClaim("artifactory://jfrog/npm-local", map[string]any{
		"provider": "jfrog", "ecosystem": "npm", "registry": server.URL + "/art-500/api/npm/npm-local",
		"api_url": server.URL + "/art-500", "repository": "npm-local", "discovery_mode": "artifactory_aql",
		"scope_id": "artifactory://jfrog/npm-local",
	}))
	assertPartialWithWarning(t, "artifactory repo info 404", runClaim("artifactory://jfrog/npm-local", map[string]any{
		"provider": "jfrog", "ecosystem": "npm", "registry": server.URL + "/art-404/api/npm/npm-local",
		"api_url": server.URL + "/art-404", "repository": "npm-local", "discovery_mode": "artifactory_aql",
		"scope_id": "artifactory://jfrog/npm-local",
	}))
}
