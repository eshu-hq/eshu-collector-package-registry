// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestGitHubPackagesVersionsPaginationMultiPageCompleteAndTruncated(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		pkgName        string
		verLimit       int
		pageSizes      []int
		trailingLink   bool
		wantState      sdk.ResultState
		wantPageCalls  int32
		wantVersions   int
		wantTruncWarns int
	}{
		{
			name:          "version_limit_above_100_completes_across_pages",
			pkgName:       "big-lib",
			verLimit:      150,
			pageSizes:     []int{100, 25},
			wantState:     sdk.ResultComplete,
			wantPageCalls: 2,
			wantVersions:  125,
		},
		{
			name:           "version_limit_100_with_101_versions_across_pages_warns_once",
			pkgName:        "edge-lib",
			verLimit:       100,
			pageSizes:      []int{100, 1},
			wantState:      sdk.ResultPartial,
			wantPageCalls:  2,
			wantVersions:   100,
			wantTruncWarns: 1,
		},
		{
			name:           "stops_fetching_pages_once_verlimit_exceeded_without_duplicate_warning",
			pkgName:        "huge-lib",
			verLimit:       120,
			pageSizes:      []int{100, 100, 100},
			wantState:      sdk.ResultPartial,
			wantPageCalls:  2,
			wantVersions:   120,
			wantTruncWarns: 1,
		},
		{
			name:           "version_pagination_hits_page_cap_with_next_link_emits_partial_and_warning",
			pkgName:        "paged-lib",
			verLimit:       150,
			pageSizes:      []int{5, 5, 5, 5, 5, 5, 5, 5, 5, 5},
			trailingLink:   true,
			wantState:      sdk.ResultPartial,
			wantPageCalls:  githubPackagesMaxPages,
			wantVersions:   50,
			wantTruncWarns: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var versionPageCalls atomic.Int32
			server := newGitHubVersionsPaginationServer(t, tc.pkgName, func(w http.ResponseWriter, r *http.Request, baseURL string) {
				versionPageCalls.Add(1)
				pageNum := testPageNum(t, r)
				if pageNum < 1 || pageNum > len(tc.pageSizes) {
					t.Errorf("unexpected fetch of versions page %d", pageNum)
					http.NotFound(w, r)
					return
				}
				if pageNum < len(tc.pageSizes) || tc.trailingLink {
					setGitHubNextLink(w, fmt.Sprintf("%s/orgs/acme-org/packages/npm/%s/versions?per_page=100&page=%d", baseURL, tc.pkgName, pageNum+1))
				}
				start := 1
				for i := 0; i < pageNum-1; i++ {
					start += tc.pageSizes[i]
				}
				writeHTTPTestBody(t, w, githubVersionsJSON(start, tc.pageSizes[pageNum-1]))
			})
			defer server.Close()

			res := runGitHubCatalogClaim(t, server, "acme-org", 10, tc.verLimit, "")
			if res.State != tc.wantState {
				t.Fatalf("State=%q, want %q (statuses=%+v)", res.State, tc.wantState, res.Statuses)
			}
			assertFactsDecodeAll(t, res.Facts)
			if got := versionPageCalls.Load(); got != tc.wantPageCalls {
				t.Fatalf("version page requests = %d, want %d", got, tc.wantPageCalls)
			}
			if got := countFactsByKind(res.Facts, FactKindPackageVersion); got != tc.wantVersions {
				t.Fatalf("package version facts = %d, want %d", got, tc.wantVersions)
			}
			if warnings := warningCodesByKind(t, res.Facts, "version_limit_truncated"); len(warnings) != tc.wantTruncWarns {
				t.Fatalf("version_limit_truncated warnings = %d (%v), want %d", len(warnings), warnings, tc.wantTruncWarns)
			}
		})
	}

	t.Run("secondary_errors_on_subsequent_version_pages", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name        string
			page2Status int
			page2Body   string
			wantState   sdk.ResultState
			wantWarn    string
			wantClass   string
		}{
			{
				name:        "404_keeps_page1_and_warns",
				page2Status: http.StatusNotFound,
				wantState:   sdk.ResultPartial,
				wantWarn:    warningCodeSecondaryFetchFailed,
			},
			{
				name:        "malformed_json_keeps_page1_and_warns",
				page2Status: http.StatusOK,
				page2Body:   `{`,
				wantState:   sdk.ResultPartial,
				wantWarn:    warningCodeMalformedMetadata,
			},
			{
				name:        "401_aborts_terminal_auth_denied",
				page2Status: http.StatusUnauthorized,
				wantState:   sdk.ResultTerminal,
				wantClass:   RegistryFailureAuthDenied,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				server := newGitHubVersionsPaginationServer(t, "flaky-lib", func(w http.ResponseWriter, r *http.Request, baseURL string) {
					if testPageNum(t, r) == 2 {
						if tc.page2Status != http.StatusOK {
							http.Error(w, "err", tc.page2Status)
							return
						}
						writeHTTPTestBody(t, w, tc.page2Body)
						return
					}
					setGitHubNextLink(w, baseURL+"/orgs/acme-org/packages/npm/flaky-lib/versions?page=2")
					writeHTTPTestBody(t, w, githubVersionsJSON(1, 2))
				})
				defer server.Close()

				res := runGitHubCatalogClaim(t, server, "acme-org", 10, 20, "")
				if res.State != tc.wantState {
					t.Fatalf("State=%q, want %q (statuses=%+v)", res.State, tc.wantState, res.Statuses)
				}
				if tc.wantClass != "" {
					if len(res.Statuses) != 1 || res.Statuses[0].FailureClass != tc.wantClass {
						t.Fatalf("Statuses=%+v, want failure class %q", res.Statuses, tc.wantClass)
					}
					return
				}
				assertFactsDecodeAll(t, res.Facts)
				if got := countFactsByKind(res.Facts, FactKindPackageVersion); got != 2 {
					t.Fatalf("package version facts = %d, want 2 from page 1", got)
				}
				if got := warningCodesByKind(t, res.Facts, tc.wantWarn); len(got) != 1 {
					t.Fatalf("warnings with code %q = %v, want 1", tc.wantWarn, got)
				}
			})
		}
	})

	t.Run("link_header_rejects_scheme_downgrade", func(t *testing.T) {
		t.Parallel()

		if got := parseGitHubNextLink(
			`<http://api.github.com/orgs/acme/packages?page=2>; rel="next"`,
			"https://api.github.com/orgs/acme/packages",
		); got != "" {
			t.Fatalf("HTTPS->HTTP downgrade link must be rejected, got %q", got)
		}
	})
}

func TestGitHubPackagesListPaginationPageCapWarnsPartial(t *testing.T) {
	t.Parallel()

	t.Run("package_list_hits_page_cap_with_next_link_emits_partial_and_warning", func(t *testing.T) {
		t.Parallel()

		var listPageCalls atomic.Int32
		const secretToken = "ghs_pagination_canary_secret"
		server := newGitHubListPaginationServer(t, secretToken, func(w http.ResponseWriter, r *http.Request, baseURL string) {
			listPageCalls.Add(1)
			pageNum := testPageNum(t, r)
			if pageNum > githubPackagesMaxPages {
				t.Errorf("fetched package list page %d beyond page cap %d", pageNum, githubPackagesMaxPages)
				http.NotFound(w, r)
				return
			}
			setGitHubNextLink(w, fmt.Sprintf("%s/orgs/acme-org/packages?package_type=npm&page=%d", baseURL, pageNum+1))
			writeHTTPTestBody(t, w, fmt.Sprintf(
				`[{"name":"pkg-%02d-a","package_type":"npm","visibility":"private"},{"name":"pkg-%02d-b","package_type":"npm","visibility":"private"}]`,
				pageNum, pageNum,
			))
		})
		defer server.Close()

		res := runGitHubCatalogClaim(t, server, "acme-org", 50, 5, secretToken)
		if res.State != sdk.ResultPartial {
			t.Fatalf("State=%q, want partial when package list hits 10-page cap with next link", res.State)
		}
		assertFactsDecodeAll(t, res.Facts)
		if bytes.Contains(mustMarshalTestJSON(t, res), []byte(secretToken)) {
			t.Fatal("GitHub token leaked in result")
		}
		if got := listPageCalls.Load(); got != githubPackagesMaxPages {
			t.Fatalf("package list page requests = %d, want %d", got, githubPackagesMaxPages)
		}
		if got := countFactsByKind(res.Facts, FactKindPackage); got != 20 {
			t.Fatalf("package facts = %d, want 20", got)
		}
		var pkgWarnings []map[string]any
		for _, f := range res.Facts {
			if f.Kind == FactKindWarning && mustPayloadString(t, f.Payload, "warning_code") == "package_limit_truncated" {
				pkgWarnings = append(pkgWarnings, f.Payload)
			}
		}
		if len(pkgWarnings) != 1 {
			t.Fatalf("package_limit_truncated warnings = %d, want 1", len(pkgWarnings))
		}
		if key := mustPayloadString(t, pkgWarnings[0], "warning_key"); key != "package-limit:acme-org" {
			t.Fatalf("warning_key = %q, want %q", key, "package-limit:acme-org")
		}
		if msg := mustPayloadString(t, pkgWarnings[0], "message"); !strings.Contains(msg, "acme-org") {
			t.Fatalf("warning message %q must name owner acme-org", msg)
		}
	})

	t.Run("package_list_pkglimit_above_1000_reports_page_cap_truncation", func(t *testing.T) {
		t.Parallel()

		server := newGitHubListPaginationServer(t, "", func(w http.ResponseWriter, r *http.Request, baseURL string) {
			pageNum := testPageNum(t, r)
			setGitHubNextLink(w, fmt.Sprintf("%s/orgs/acme-org/packages?package_type=npm&page=%d", baseURL, pageNum+1))
			var b strings.Builder
			b.WriteByte('[')
			for i := 0; i < 100; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"name":"pkg-%02d-%03d","package_type":"npm","visibility":"public"}`, pageNum, i)
			}
			b.WriteByte(']')
			writeHTTPTestBody(t, w, b.String())
		})
		defer server.Close()

		provider := HTTPMetadataProvider{Client: server.Client()}
		doc, err := provider.fetchGitHubPackagesCatalog(context.Background(), FetchTarget{
			Base: TargetConfig{
				Provider:     "github_packages",
				Ecosystem:    EcosystemNPM,
				Namespace:    "acme-org",
				PackageLimit: 1500,
				VersionLimit: 5,
			},
			APIURL:        server.URL,
			DiscoveryMode: DiscoveryModeGitHubPackages,
		})
		if err != nil {
			t.Fatalf("fetchGitHubPackagesCatalog() error = %v", err)
		}
		var bundle catalogBundle
		if err := json.Unmarshal(doc.Body, &bundle); err != nil {
			t.Fatalf("unmarshal bundle error = %v", err)
		}
		if len(bundle.Packages) != 1000 {
			t.Fatalf("bundle packages = %d, want 1000", len(bundle.Packages))
		}
		foundWarn := false
		for _, w := range bundle.Warnings {
			if w.WarningCode == "package_limit_truncated" && w.WarningKey == "package-limit:acme-org" {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("warnings = %+v, want package_limit_truncated for acme-org", bundle.Warnings)
		}
	})

	t.Run("package_list_reaches_pkglimit_on_page_10_with_next_link_emits_single_warning", func(t *testing.T) {
		t.Parallel()

		server := newGitHubListPaginationServer(t, "", func(w http.ResponseWriter, r *http.Request, baseURL string) {
			pageNum := testPageNum(t, r)
			setGitHubNextLink(w, fmt.Sprintf("%s/orgs/acme-org/packages?package_type=npm&page=%d", baseURL, pageNum+1))
			writeHTTPTestBody(t, w, fmt.Sprintf(`[{"name":"pkg-%02d","package_type":"npm","visibility":"public"}]`, pageNum))
		})
		defer server.Close()

		res := runGitHubCatalogClaim(t, server, "acme-org", 10, 5, "")
		if res.State != sdk.ResultPartial {
			t.Fatalf("State=%q, want partial", res.State)
		}
		assertFactsDecodeAll(t, res.Facts)
		if got := warningCodesByKind(t, res.Facts, "package_limit_truncated"); len(got) != 1 {
			t.Fatalf("package_limit_truncated warnings = %d (%v), want exactly 1", len(got), got)
		}
	})

	t.Run("package_list_finishes_on_page_10_without_next_link_is_complete", func(t *testing.T) {
		t.Parallel()

		server := newGitHubListPaginationServer(t, "", func(w http.ResponseWriter, r *http.Request, baseURL string) {
			pageNum := testPageNum(t, r)
			if pageNum < githubPackagesMaxPages {
				setGitHubNextLink(w, fmt.Sprintf("%s/orgs/acme-org/packages?package_type=npm&page=%d", baseURL, pageNum+1))
			}
			writeHTTPTestBody(t, w, fmt.Sprintf(`[{"name":"pkg-%02d","package_type":"npm","visibility":"public"}]`, pageNum))
		})
		defer server.Close()

		res := runGitHubCatalogClaim(t, server, "acme-org", 50, 5, "")
		if res.State != sdk.ResultComplete {
			t.Fatalf("State=%q, want complete when page 10 has no next link", res.State)
		}
		assertFactsDecodeAll(t, res.Facts)
		if got := countFactsByKind(res.Facts, FactKindPackage); got != 10 {
			t.Fatalf("package facts = %d, want 10", got)
		}
		if got := countFactsByKind(res.Facts, FactKindWarning); got != 0 {
			t.Fatalf("warning facts = %d, want 0", got)
		}
	})
}

func newGitHubVersionsPaginationServer(
	t *testing.T,
	pkgName string,
	versionsHandler func(w http.ResponseWriter, r *http.Request, baseURL string),
) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orgs/acme-org/packages":
			writeHTTPTestBody(t, w, fmt.Sprintf(`[{"name":%q,"package_type":"npm","visibility":"public"}]`, pkgName))
		case "/orgs/acme-org/packages/npm/" + pkgName + "/versions":
			versionsHandler(w, r, server.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	return server
}

func newGitHubListPaginationServer(
	t *testing.T,
	requiredToken string,
	listHandler func(w http.ResponseWriter, r *http.Request, baseURL string),
) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requiredToken != "" && r.Header.Get("Authorization") != "Bearer "+requiredToken {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/orgs/acme-org/packages":
			listHandler(w, r, server.URL)
		case strings.HasPrefix(r.URL.Path, "/orgs/acme-org/packages/npm/") && strings.HasSuffix(r.URL.Path, "/versions"):
			writeHTTPTestBody(t, w, `[{"id":1,"name":"1.0.0","created_at":"2026-01-01T00:00:00Z"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	return server
}

func testPageNum(t *testing.T, r *http.Request) int {
	t.Helper()
	raw := r.URL.Query().Get("page")
	if raw == "" {
		return 1
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		t.Errorf("invalid test page query %q: %v", raw, err)
		return 1
	}
	return parsed
}

func setGitHubNextLink(w http.ResponseWriter, nextURL string) {
	w.Header().Set("Link", `<`+nextURL+`>; rel="next"`)
}

func runGitHubCatalogClaim(t *testing.T, server *httptest.Server, owner string, pkgLimit, verLimit int, token string) sdk.Result {
	t.Helper()
	scopeID := "github://npm.pkg.github.com/" + owner
	targetCfg := map[string]any{
		"provider":       "github_packages",
		"ecosystem":      "npm",
		"registry":       "https://npm.pkg.github.com",
		"api_url":        server.URL,
		"namespace":      owner,
		"owner_type":     "org",
		"discovery_mode": "github_packages",
		"scope_id":       scopeID,
		"package_limit":  pkgLimit,
		"version_limit":  verLimit,
	}
	cfg := map[string]any{"targets": []any{targetCfg}}
	if token != "" {
		targetCfg["auth_mode"] = "host_minted"
		targetCfg["visibility"] = "private"
		cfg["host_github_app_token"] = map[string]any{"token": token, "scope_id": scopeID}
	}
	handler := Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	return handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config:          cfg,
	})
}

func githubVersionsJSON(start, count int) string {
	var b strings.Builder
	b.WriteByte('[')
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < count; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		n := start + i
		ts := base.Add(time.Duration(n) * time.Hour).Format(time.RFC3339)
		fmt.Fprintf(&b, `{"id":%d,"name":"1.0.%d","created_at":"%s"}`, n, n, ts)
	}
	b.WriteByte(']')
	return b.String()
}

func countFactsByKind(facts []sdk.Fact, kind string) int {
	n := 0
	for _, f := range facts {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

func warningCodesByKind(t *testing.T, facts []sdk.Fact, wantCode string) []string {
	t.Helper()
	var out []string
	for _, f := range facts {
		if f.Kind == FactKindWarning && mustPayloadString(t, f.Payload, "warning_code") == wantCode {
			out = append(out, mustPayloadString(t, f.Payload, "warning_key"))
		}
	}
	return out
}
