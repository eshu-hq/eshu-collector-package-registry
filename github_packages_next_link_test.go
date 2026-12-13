// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// A rel="next" link that pagination refuses to follow means more data exists,
// so the claim must be partial and carry a truncation warning.
func TestGitHubPackagesRefusedNextLinkWarnsPartial(t *testing.T) {
	t.Parallel()

	const listPath = "/orgs/acme-org/packages"
	const versionsPath = "/orgs/acme-org/packages/npm/lib/versions"

	crossHost := func(string) string { return "https://evil.invalid/next?page=2" }
	downgrade := func(baseURL string) string {
		return "http://" + strings.TrimPrefix(baseURL, "https://") + "/next?page=2"
	}

	for _, tc := range []struct {
		name        string
		linkedPath  string
		next        func(baseURL string) string
		wantCode    string
		wantWarnKey string
	}{
		{"package_list_cross_host", listPath, crossHost, "package_limit_truncated", "package-limit:acme-org"},
		{"package_list_downgrade", listPath, downgrade, "package_limit_truncated", "package-limit:acme-org"},
		{"versions_cross_host", versionsPath, crossHost, "version_limit_truncated", "version-limit:@acme-org/lib"},
		{"versions_downgrade", versionsPath, downgrade, "version_limit_truncated", "version-limit:@acme-org/lib"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path == tc.linkedPath {
					setGitHubNextLink(w, tc.next(server.URL))
				}
				switch r.URL.Path {
				case listPath:
					writeHTTPTestBody(t, w, `[{"name":"lib","package_type":"npm","visibility":"public"}]`)
				case versionsPath:
					writeHTTPTestBody(t, w, githubVersionsJSON(1, 2))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			res := runGitHubCatalogClaim(t, server, "acme-org", 10, 5, "")
			if res.State != sdk.ResultPartial {
				t.Fatalf("State=%q, want partial (statuses=%+v)", res.State, res.Statuses)
			}
			assertFactsDecodeAll(t, res.Facts)
			if got := requests.Load(); got != 2 {
				t.Fatalf("requests = %d, want 2 (list and versions, no next page)", got)
			}
			if got := countFactsByKind(res.Facts, FactKindPackageVersion); got != 2 {
				t.Fatalf("package version facts = %d, want 2", got)
			}
			if got := warningCodesByKind(t, res.Facts, tc.wantCode); len(got) != 1 || got[0] != tc.wantWarnKey {
				t.Fatalf("%s warning keys = %v, want [%s]", tc.wantCode, got, tc.wantWarnKey)
			}
			assertRefusedLinkMessage(t, res.Facts)
			if bytes.Contains(mustMarshalTestJSON(t, res), []byte("/next?page=2")) {
				t.Fatal("refused link URL must not be echoed in the result")
			}
		})
	}
}

// assertRefusedLinkMessage checks the warning names the real cause and does
// not claim the page cap was reached.
func assertRefusedLinkMessage(t *testing.T, facts []sdk.Fact) {
	t.Helper()
	for _, f := range facts {
		if f.Kind != FactKindWarning {
			continue
		}
		msg := mustPayloadString(t, f.Payload, "message")
		if !strings.Contains(msg, "refused") || strings.Contains(msg, "pagination cap") {
			t.Fatalf("warning message = %q, want refused-link cause", msg)
		}
		return
	}
	t.Fatalf("no warning fact in %d facts", len(facts))
}

func TestParseGitHubNextLink(t *testing.T) {
	t.Parallel()

	const httpsCurrent = "https://api.github.com/orgs/acme/packages"
	const httpCurrent = "http://api.github.com/orgs/acme/packages"
	const httpsNext = "https://api.github.com/orgs/acme/packages?page=2"
	const httpNext = "http://api.github.com/orgs/acme/packages?page=2"
	next := func(u string) string { return "<" + u + `>; rel="next"` }

	for _, tc := range []struct {
		name         string
		current      string
		header       string
		wantURL      string
		wantRejected bool
	}{
		{name: "empty_header", current: httpsCurrent},
		{name: "no_rel_next", current: httpsCurrent, header: "<" + httpsNext + `>; rel="last"`},
		{name: "same_scheme", current: httpsCurrent, header: next(httpsNext), wantURL: httpsNext},
		{name: "http_to_https_upgrade", current: httpCurrent, header: next(httpsNext), wantURL: httpsNext},
		{name: "https_to_http_downgrade", current: httpsCurrent, header: next(httpNext), wantRejected: true},
		{name: "cross_host", current: httpsCurrent, header: next("https://evil.invalid/p"), wantRejected: true},
		{name: "empty_host", current: httpsCurrent, header: next("/orgs/acme/packages?page=2"), wantRejected: true},
		{name: "unparseable_next", current: httpsCurrent, header: next("https://api.github.com/%zz"), wantRejected: true},
		{name: "unparseable_current", current: "https://api.github.com/%zz", header: next(httpsNext), wantRejected: true},
		{name: "missing_angle_brackets", current: httpsCurrent, header: `malformed; rel="next"`, wantRejected: true},
		{
			name:    "later_valid_next_wins",
			current: httpsCurrent,
			header:  next("https://evil.invalid/p") + ", " + next(httpsNext),
			wantURL: httpsNext,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gotURL, gotRejected := parseGitHubNextLink(tc.current, tc.header)
			if gotURL != tc.wantURL || gotRejected != tc.wantRejected {
				t.Fatalf("parseGitHubNextLink() = (%q, %v), want (%q, %v)", gotURL, gotRejected, tc.wantURL, tc.wantRejected)
			}
		})
	}
}

// Hitting package_limit with more pages left is reported as a package_limit
// truncation, not as a page cap or refused link.
func TestGitHubPackagesListLimitReachedWithNextLinkNamesLimit(t *testing.T) {
	t.Parallel()

	server := newGitHubListPaginationServer(t, "", func(w http.ResponseWriter, _ *http.Request, baseURL string) {
		setGitHubNextLink(w, baseURL+"/orgs/acme-org/packages?page=2")
		writeHTTPTestBody(t, w, `[{"name":"lib","package_type":"npm","visibility":"public"}]`)
	})
	defer server.Close()

	res := runGitHubCatalogClaim(t, server, "acme-org", 1, 5, "")
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial", res.State)
	}
	for _, f := range res.Facts {
		if f.Kind != FactKindWarning {
			continue
		}
		if msg := mustPayloadString(t, f.Payload, "message"); !strings.Contains(msg, "due to package_limit 1") {
			t.Fatalf("warning message = %q, want package_limit cause", msg)
		}
		return
	}
	t.Fatal("no warning fact")
}
