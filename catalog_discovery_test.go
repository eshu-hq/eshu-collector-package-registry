// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestArtifactoryAQLAndStorageCatalogDiscovery(t *testing.T) {
	t.Parallel()

	const secretPassword = "artifactory-secret-canary"
	envVars := map[string]string{
		"ARTIFACTORY_USER": "scanner",
		"ARTIFACTORY_PASS": secretPassword,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "scanner" || pass != secretPassword {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/artifactory/api/repositories/npm-local":
			writeHTTPTestBody(t, w, `{"key":"npm-local","rclass":"local","packageType":"npm","url":"https://jfrog.invalid/artifactory/npm-local"}`)
		case "/artifactory/api/search/aql":
			writeHTTPTestBody(t, w, `{
				"results": [
					{"repo":"npm-local","path":"alpha/-","name":"alpha-1.0.0.tgz","size":120,"actual_sha1":"s1","sha256":"h1","modified":"2026-01-01T00:00:00Z"},
					{"repo":"npm-local","path":"beta/-","name":"beta-2.1.0.tgz","size":220,"actual_sha1":"s2","sha256":"h2","modified":"2026-02-01T00:00:00Z"},
					{"repo":"npm-local","path":"gamma/-","name":"gamma-3.0.0.tgz","size":320,"actual_sha1":"s3","sha256":"h3","modified":"2026-03-01T00:00:00Z"}
				]
			}`)
		case "/artifactory/api/storage/npm-local":
			writeHTTPTestBody(t, w, `{
				"repo":"npm-local",
				"files":[
					{"uri":"/delta/delta-1.2.3.tgz","size":44,"sha1":"d1","sha2":"d2","lastModified":"2026-03-01T00:00:00Z"}
				]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var logBuf bytes.Buffer
	handler := Handler{
		Getenv:   func(k string) string { return envVars[k] },
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
		Log:      &logBuf,
	}

	scopeAQL := "artifactory://jfrog.invalid/npm-local"
	resAQL := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeAQL),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":       "jfrog",
			"ecosystem":      "npm",
			"registry":       server.URL + "/artifactory/api/npm/npm-local",
			"api_url":        server.URL + "/artifactory",
			"repository":     "npm-local",
			"discovery_mode": "artifactory_aql",
			"scope_id":       scopeAQL,
			"visibility":     "private",
			"package_limit":  2,
			"version_limit":  2,
			"username_env":   "ARTIFACTORY_USER",
			"password_env":   "ARTIFACTORY_PASS",
		}),
	})
	if resAQL.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to package truncation", resAQL.State)
	}
	assertFactsDecodeAll(t, resAQL.Facts)
	rawAQL := mustMarshalTestJSON(t, resAQL)
	if bytes.Contains(rawAQL, []byte(secretPassword)) || bytes.Contains(logBuf.Bytes(), []byte(secretPassword)) {
		t.Fatal("secret leaked in Artifactory AQL result or logs")
	}

	var hostingCount, pkgCount int
	for _, fact := range resAQL.Facts {
		switch fact.Kind {
		case FactKindRepositoryHosting:
			hostingCount++
		case FactKindPackage:
			pkgCount++
		}
	}
	if hostingCount != 1 || pkgCount != 2 {
		t.Fatalf("hosting=%d pkg=%d, want 1 and 2 bounded packages", hostingCount, pkgCount)
	}

	scopeStorage := "artifactory://jfrog.invalid/npm-local-storage"
	resStorage := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeStorage),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":       "jfrog",
			"ecosystem":      "npm",
			"registry":       server.URL + "/artifactory/api/npm/npm-local",
			"repository":     "npm-local",
			"discovery_mode": "artifactory_storage",
			"scope_id":       scopeStorage,
			"visibility":     "private",
			"username_env":   "ARTIFACTORY_USER",
			"password_env":   "ARTIFACTORY_PASS",
		}),
	})
	if resStorage.State != sdk.ResultComplete {
		t.Fatalf("Storage State=%q, want complete", resStorage.State)
	}
	assertFactsDecodeAll(t, resStorage.Facts)
}

func TestGitHubPackagesCatalogDiscoveryAndHostMintedAuth(t *testing.T) {
	t.Parallel()

	const ghToken = "ghs_catalog_secret_canary"
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ghToken {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/orgs/acme-org/packages" && r.URL.Query().Get("page") == "":
			w.Header().Set("Link", `<`+server.URL+`/orgs/acme-org/packages?package_type=npm&page=2>; rel="next"`)
			writeHTTPTestBody(t, w, `[
				{"name":"core-lib","package_type":"npm","visibility":"private","html_url":"https://github.com/orgs/acme-org/packages/npm/package/core-lib"}
			]`)
		case r.URL.Path == "/orgs/acme-org/packages" && r.URL.Query().Get("page") == "2":
			writeHTTPTestBody(t, w, `[
				{"name":"extra-lib","package_type":"npm","visibility":"public","html_url":"https://github.com/orgs/acme-org/packages/npm/package/extra-lib"}
			]`)
		case r.URL.Path == "/orgs/acme-org/packages/npm/core-lib/versions":
			writeHTTPTestBody(t, w, `[
				{"id":10,"name":"1.0.0","created_at":"2025-01-01T00:00:00Z"},
				{"id":20,"name":"2.0.0","created_at":"2026-01-01T00:00:00Z"}
			]`)
		case r.URL.Path == "/users/acme-user/packages":
			writeHTTPTestBody(t, w, `[{"name":"user-lib","package_type":"npm","visibility":"public"}]`)
		case r.URL.Path == "/users/acme-user/packages/npm/user-lib/versions":
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	const scopeID = "github://npm.pkg.github.com/acme-org"
	var logBuf bytes.Buffer
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
		Log:      &logBuf,
	}
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: map[string]any{
			"host_github_app_token": map[string]any{
				"token":    ghToken,
				"scope_id": scopeID,
			},
			"targets": []any{
				map[string]any{
					"provider":       "github_packages",
					"ecosystem":      "npm",
					"registry":       "https://npm.pkg.github.com",
					"api_url":        server.URL,
					"namespace":      "acme-org",
					"owner_type":     "org",
					"discovery_mode": "github_packages",
					"auth_mode":      "host_minted",
					"scope_id":       scopeID,
					"visibility":     "private",
					"package_limit":  1,
					"version_limit":  1,
				},
			},
		},
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial due to package/version truncation", res.State)
	}
	assertFactsDecodeAll(t, res.Facts)
	rawRes := mustMarshalTestJSON(t, res)
	if bytes.Contains(rawRes, []byte(ghToken)) || bytes.Contains(logBuf.Bytes(), []byte(ghToken)) {
		t.Fatal("GitHub token leaked in result or logs")
	}

	// User-owned packages path routed via discovery_mode="catalog" + provider="github_packages"
	const userScope = "github://npm.pkg.github.com/acme-user"
	resUser := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(userScope),
		Contract:        Contract(),
		Config: map[string]any{
			"host_github_app_token": map[string]any{
				"token":    ghToken,
				"scope_id": userScope,
			},
			"targets": []any{
				map[string]any{
					"provider":       "github_packages",
					"ecosystem":      "npm",
					"registry":       "https://npm.pkg.github.com",
					"api_url":        server.URL,
					"namespace":      "acme-user",
					"owner_type":     "user",
					"discovery_mode": "catalog",
					"auth_mode":      "host_minted",
					"scope_id":       userScope,
					"visibility":     "private",
				},
			},
		},
	})
	if resUser.State != sdk.ResultPartial {
		t.Fatalf("user catalog State=%q, want partial when versions endpoint returns 404", resUser.State)
	}
	assertFactsDecodeAll(t, resUser.Facts)
	hasUserWarning := false
	for _, fact := range resUser.Facts {
		if fact.Kind == FactKindWarning {
			hasUserWarning = true
		}
	}
	if !hasUserWarning {
		t.Fatal("user catalog 404 versions must emit a warning fact")
	}

	// Auth failure check: bad token -> terminal auth denied without leak
	res403 := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: map[string]any{
			"host_github_app_token": map[string]any{
				"token":    "wrong-token",
				"scope_id": scopeID,
			},
			"targets": []any{
				map[string]any{
					"provider":       "github_packages",
					"ecosystem":      "npm",
					"registry":       "https://npm.pkg.github.com",
					"api_url":        server.URL,
					"namespace":      "acme-org",
					"discovery_mode": "github_packages",
					"auth_mode":      "host_minted",
					"scope_id":       scopeID,
					"visibility":     "private",
				},
			},
		},
	})
	if res403.State != sdk.ResultTerminal || len(res403.Statuses) != 1 || res403.Statuses[0].FailureClass != RegistryFailureAuthDenied {
		t.Fatalf("403 state/status = %q / %+v, want terminal registry_auth_denied", res403.State, res403.Statuses)
	}
}
