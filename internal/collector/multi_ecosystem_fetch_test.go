// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
)

func assertFactsDecodeAll(t *testing.T, facts []sdk.Fact) {
	t.Helper()
	for i, fact := range facts {
		env := factschema.Envelope{
			FactKind:         fact.Kind,
			SchemaVersion:    fact.SchemaVersion,
			StableFactKey:    fact.StableKey,
			ScopeID:          fact.SourceRef.ScopeID,
			GenerationID:     fact.SourceRef.GenerationID,
			SourceConfidence: string(fact.SourceConfidence),
			ObservedAt:       fact.ObservedAt,
			Payload:          fact.Payload,
		}
		switch fact.Kind {
		case FactKindPackage:
			if _, err := factschema.DecodePackageRegistryPackage(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryPackage: %v", i, err)
			}
		case FactKindPackageVersion:
			if _, err := factschema.DecodePackageRegistryPackageVersion(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryPackageVersion: %v", i, err)
			}
		case FactKindPackageDependency:
			if _, err := factschema.DecodePackageRegistryPackageDependency(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryPackageDependency: %v", i, err)
			}
		case FactKindPackageArtifact:
			if _, err := factschema.DecodePackageRegistryPackageArtifact(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryPackageArtifact: %v", i, err)
			}
		case FactKindSourceHint:
			if _, err := factschema.DecodePackageRegistrySourceHint(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistrySourceHint: %v", i, err)
			}
		case FactKindVulnerabilityHint:
			if _, err := factschema.DecodePackageRegistryVulnerabilityHint(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryVulnerabilityHint: %v", i, err)
			}
		case FactKindRegistryEvent:
			if _, err := factschema.DecodePackageRegistryRegistryEvent(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryRegistryEvent: %v", i, err)
			}
		case FactKindRepositoryHosting:
			if _, err := factschema.DecodePackageRegistryRepositoryHosting(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryRepositoryHosting: %v", i, err)
			}
		case FactKindWarning:
			if _, err := factschema.DecodePackageRegistryWarning(env); err != nil {
				t.Fatalf("fact[%d] DecodePackageRegistryWarning: %v", i, err)
			}
		default:
			t.Fatalf("unexpected fact kind %q", fact.Kind)
		}
	}
}

func TestCargoLiveFetcherAndParserBounds(t *testing.T) {
	t.Parallel()

	var depRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/crates/serde":
			writeHTTPTestBody(t, w, `{
				"crate": {
					"id": "serde",
					"repository": "https://github.com/serde-rs/serde",
					"homepage": "https://serde.rs"
				},
				"versions": [
					{"num": "1.0.100", "created_at": "2024-01-01T00:00:00Z", "yanked": false, "license": "MIT OR Apache-2.0", "checksum": "aaa", "dl_path": "/api/v1/crates/serde/1.0.100/download"},
					{"num": "1.0.200", "created_at": "2025-02-01T00:00:00Z", "yanked": false, "license": "MIT OR Apache-2.0", "checksum": "bbb", "dl_path": "/api/v1/crates/serde/1.0.200/download"},
					{"num": "1.0.50", "created_at": "2023-01-01T00:00:00Z", "yanked": true, "license": "MIT", "checksum": "ccc", "dl_path": "/api/v1/crates/serde/1.0.50/download"}
				]
			}`)
		case "/api/v1/crates/serde/1.0.200/dependencies":
			depRequests.Add(1)
			writeHTTPTestBody(t, w, `{"dependencies":[{"crate_id":"serde_derive","req":"=1.0.200","kind":"normal","optional":true},{"crate_id":"cc","req":"1.0","kind":"build"}]}`)
		case "/api/v1/crates/serde/1.0.100/dependencies":
			depRequests.Add(1)
			writeHTTPTestBody(t, w, `{"dependencies":[{"crate_id":"trybuild","req":"1.0","kind":"dev","optional":false}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scopeID := "cargo://" + strings.TrimPrefix(server.URL, "http://") + "/serde"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":      "crates",
			"ecosystem":     "cargo",
			"registry":      server.URL,
			"scope_id":      scopeID,
			"packages":      []any{"serde"},
			"version_limit": 2,
		}),
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to version truncation", res.State)
	}
	if depRequests.Load() != 2 {
		t.Fatalf("dependency requests = %d, want bounded 2", depRequests.Load())
	}
	assertFactsDecodeAll(t, res.Facts)
	var versions []string
	for _, fact := range res.Facts {
		if fact.Kind == FactKindPackageVersion {
			versions = append(versions, mustPayloadString(t, fact.Payload, "version"))
		}
	}
	if len(versions) != 2 || versions[0] != "1.0.200" || versions[1] != "1.0.100" {
		t.Fatalf("kept versions = %v, want [1.0.200 1.0.100]", versions)
	}
}

func TestRubyGemsLiveFetcherAndParserBounds(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/gems/rails.json":
			writeHTTPTestBody(t, w, `{
				"name": "rails",
				"version": "7.2.0",
				"licenses": ["MIT"],
				"source_code_uri": "https://github.com/rails/rails",
				"homepage_uri": "https://rubyonrails.org",
				"dependencies": {
					"runtime": [{"name": "activesupport", "requirements": "= 7.2.0"}],
					"development": [{"name": "bundler", "requirements": ">= 2.0"}]
				}
			}`)
		case "/api/v1/versions/rails.json":
			writeHTTPTestBody(t, w, `[
				{"number": "7.0.0", "created_at": "2023-01-01T00:00:00Z", "yanked": false, "sha": "sha1"},
				{"number": "7.2.0", "created_at": "2025-01-01T00:00:00Z", "yanked": false, "sha": "sha2"},
				{"number": "7.1.0", "created_at": "2024-01-01T00:00:00Z", "yanked": true, "sha": "sha3"}
			]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scopeID := "rubygems://" + strings.TrimPrefix(server.URL, "http://") + "/rails"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":      "rubygems",
			"ecosystem":     "rubygems",
			"registry":      server.URL,
			"scope_id":      scopeID,
			"packages":      []any{"rails"},
			"version_limit": 2,
		}),
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to version truncation", res.State)
	}
	assertFactsDecodeAll(t, res.Facts)
	var versions []string
	for _, fact := range res.Facts {
		if fact.Kind == FactKindPackageVersion {
			versions = append(versions, mustPayloadString(t, fact.Payload, "version"))
		}
	}
	if len(versions) != 2 || versions[0] != "7.2.0" || versions[1] != "7.1.0" {
		t.Fatalf("kept versions = %v, want [7.2.0 7.1.0]", versions)
	}

	// Single gem JSON document (no versions wrapper) must also parse.
	singleParsed, err := ParseRubyGemsPackageMetadata(MetadataParserContext{
		Ecosystem:           EcosystemRubyGems,
		Registry:            "https://rubygems.org",
		ScopeID:             "rubygems://rubygems.org/rake",
		GenerationID:        "gen-1",
		CollectorInstanceID: "col-1",
	}, []byte(`{"name":"rake","version":"13.2.1","licenses":["MIT"]}`))
	if err != nil || len(singleParsed.Versions) != 1 || singleParsed.Versions[0].Version != "13.2.1" {
		t.Fatalf("single rubygems doc parse = %+v, err=%v", singleParsed.Versions, err)
	}
}

func TestGoProxyLiveFetcherBoundsAndOrdering(t *testing.T) {
	t.Parallel()

	var versionFetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/!mod/@v/list":
			writeHTTPTestBody(t, w, "v1.0.0\nv1.2.0\nv1.10.0\n")
		case "/example.com/!mod/@latest":
			writeHTTPTestBody(t, w, `{"Version":"v1.10.0","Time":"2026-01-10T00:00:00Z"}`)
		case "/example.com/!mod/@v/v1.10.0.info":
			versionFetches.Add(1)
			writeHTTPTestBody(t, w, `{"Version":"v1.10.0","Time":"2026-01-10T00:00:00Z"}`)
		case "/example.com/!mod/@v/v1.10.0.mod":
			writeHTTPTestBody(t, w, "module example.com/Mod\n\nrequire (\n\texample.com/dep v0.5.0\n)\n")
		case "/example.com/!mod/@v/v1.2.0.info":
			versionFetches.Add(1)
			writeHTTPTestBody(t, w, `{"Version":"v1.2.0","Time":"2025-05-01T00:00:00Z"}`)
		case "/example.com/!mod/@v/v1.2.0.mod":
			writeHTTPTestBody(t, w, "module example.com/Mod\n\nrequire example.com/dep v0.4.0\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scopeID := "gomod://" + strings.TrimPrefix(server.URL, "http://") + "/example.com/Mod"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":      "goproxy",
			"ecosystem":     "gomod",
			"registry":      server.URL,
			"scope_id":      scopeID,
			"packages":      []any{"example.com/Mod"},
			"version_limit": 2,
		}),
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to list truncation", res.State)
	}
	if versionFetches.Load() != 2 {
		t.Fatalf("info fetches = %d, want 2", versionFetches.Load())
	}
	assertFactsDecodeAll(t, res.Facts)
	var versions []string
	for _, fact := range res.Facts {
		if fact.Kind == FactKindPackageVersion {
			versions = append(versions, mustPayloadString(t, fact.Payload, "version"))
		}
	}
	if len(versions) != 2 || versions[0] != "v1.10.0" || versions[1] != "v1.2.0" {
		t.Fatalf("kept versions = %v, want [v1.10.0 v1.2.0]", versions)
	}
}

func TestMavenLiveFetcherBoundsAndOrdering(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/com/acme/widget/maven-metadata.xml":
			writeHTTPTestBody(t, w, `<metadata>
				<groupId>com.acme</groupId>
				<artifactId>widget</artifactId>
				<versioning>
					<latest>2.0.0</latest>
					<release>2.0.0</release>
					<versions>
						<version>1.0.0</version>
						<version>1.5.0</version>
						<version>2.0.0</version>
					</versions>
				</versioning>
			</metadata>`)
		case "/com/acme/widget/2.0.0/widget-2.0.0.pom":
			writeHTTPTestBody(t, w, `<project><groupId>com.acme</groupId><artifactId>widget</artifactId><version>2.0.0</version>
				<url>https://example.com/widget</url>
				<dependencies><dependency><groupId>com.acme</groupId><artifactId>core</artifactId><version>1.0.0</version></dependency></dependencies>
			</project>`)
		case "/com/acme/widget/1.5.0/widget-1.5.0.pom":
			writeHTTPTestBody(t, w, `<project><groupId>com.acme</groupId><artifactId>widget</artifactId><version>1.5.0</version></project>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scopeID := "maven://" + strings.TrimPrefix(server.URL, "http://") + "/com.acme:widget"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":      "maven",
			"ecosystem":     "maven",
			"registry":      server.URL,
			"namespace":     "com.acme",
			"scope_id":      scopeID,
			"packages":      []any{"widget"},
			"version_limit": 2,
		}),
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to version truncation", res.State)
	}
	assertFactsDecodeAll(t, res.Facts)
	var versions []string
	for _, fact := range res.Facts {
		if fact.Kind == FactKindPackageVersion {
			versions = append(versions, mustPayloadString(t, fact.Payload, "version"))
		}
	}
	if len(versions) != 2 || versions[0] != "2.0.0" || versions[1] != "1.5.0" {
		t.Fatalf("kept versions = %v, want [2.0.0 1.5.0]", versions)
	}
}

func TestNuGetLiveFetcherBoundsAndOrdering(t *testing.T) {
	t.Parallel()

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/index.json":
			writeHTTPTestBody(t, w, `{"resources":[{"@id":"`+server.URL+`/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}`)
		case "/v3/registration/newtonsoft.json/index.json":
			writeHTTPTestBody(t, w, `{
				"items": [
					{
						"@id": "`+server.URL+`/v3/registration/newtonsoft.json/page/1.json",
						"lower": "1.0.0",
						"upper": "2.0.0",
						"items": [
							{
								"catalogEntry": {
									"id": "Newtonsoft.Json",
									"version": "1.0.0",
									"listed": false,
									"published": "2023-01-01T00:00:00Z",
									"deprecation": {"reasons": ["Legacy"]}
								}
							}
						]
					},
					{
						"@id": "`+server.URL+`/v3/registration/newtonsoft.json/page/2.json",
						"lower": "2.1.0",
						"upper": "3.0.0"
					}
				]
			}`)
		case "/v3/registration/newtonsoft.json/page/2.json":
			writeHTTPTestBody(t, w, `{
				"items": [
					{
						"catalogEntry": {
							"id": "Newtonsoft.Json",
							"version": "2.5.0",
							"listed": false,
							"deprecation": {"reasons":["Other"]},
							"published": "2024-01-01T00:00:00Z",
							"packageContent": "`+server.URL+`/pkgs/newtonsoft.json.2.5.0.nupkg"
						}
					},
					{
						"catalogEntry": {
							"id": "Newtonsoft.Json",
							"version": "3.0.0",
							"listed": true,
							"published": "2025-01-01T00:00:00Z",
							"licenseExpression": "MIT",
							"projectUrl": "https://www.newtonsoft.com/json",
							"packageContent": "`+server.URL+`/pkgs/newtonsoft.json.3.0.0.nupkg",
							"dependencyGroups": [{"targetFramework": ".NETStandard2.0", "dependencies": [{"id": "System.Text.Json", "range": "[8.0.0, )"}]}]
						}
					}
				]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scopeID := "nuget://" + strings.TrimPrefix(server.URL, "http://") + "/newtonsoft.json"
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":      "nuget",
			"ecosystem":     "nuget",
			"registry":      server.URL,
			"scope_id":      scopeID,
			"packages":      []any{"Newtonsoft.Json"},
			"version_limit": 2,
		}),
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to version truncation", res.State)
	}
	assertFactsDecodeAll(t, res.Facts)
	var versions []string
	for _, fact := range res.Facts {
		if fact.Kind == FactKindPackageVersion {
			versions = append(versions, mustPayloadString(t, fact.Payload, "version"))
		}
	}
	if len(versions) != 2 || versions[0] != "3.0.0" || versions[1] != "2.5.0" {
		t.Fatalf("kept versions = %v, want [3.0.0 2.5.0]", versions)
	}
}
