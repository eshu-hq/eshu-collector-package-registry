// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// artifactoryNPMLayoutAQL mirrors a live JFrog AQL response for an npm repo:
// internal .npm index JSON files, a remote-cache tarball, a local scoped
// tarball whose path repeats the @scope after "/-/", and an unscoped tarball.
const artifactoryNPMLayoutAQL = `{
	"results": [
		{"repo":"npm-local","path":".npm/@acme/lib-loc","name":"package.json","type":"file","size":900,"modified":"2026-05-03T00:00:00Z"},
		{"repo":"npm-local","path":".npm/@acme/lib-loc/@acme","name":"lib-loc-1.57.0.json","type":"file","size":800,"modified":"2026-05-03T00:00:00Z"},
		{"repo":"npm-local","path":"@acme/lib-loc/-/@acme","name":"lib-loc-1.57.0.tgz","type":"file","size":700,"actual_sha1":"a1","sha256":"a2","modified":"2026-05-02T00:00:00Z"},
		{"repo":"npm-remote-cache","path":"@smithy/core/-","name":"core-3.42.1.tgz","type":"file","size":600,"actual_sha1":"b1","sha256":"b2","modified":"2026-05-01T00:00:00Z"},
		{"repo":"npm-local","path":"lodash/-","name":"lodash-4.17.21.tgz","type":"file","size":500,"actual_sha1":"c1","sha256":"c2","modified":"2026-04-01T00:00:00Z"}
	]
}`

// artifactoryNPMMetadataOnlyAQL is a window that holds only .npm index files,
// which is what a busy repo returns when the AQL query does not filter them.
const artifactoryNPMMetadataOnlyAQL = `{
	"results": [
		{"repo":"npm-local","path":".npm/@acme/lib-loc","name":"package.json","type":"file","modified":"2026-05-03T00:00:00Z"},
		{"repo":"npm-local","path":".npm/@acme/lib-loc/@acme","name":"lib-loc-1.57.0.json","type":"file","modified":"2026-05-03T00:00:00Z"},
		{"repo":"npm-local","path":".npm/lodash","name":"package.json","type":"file","modified":"2026-05-02T00:00:00Z"}
	]
}`

func runArtifactoryNPMLayout(t *testing.T, aqlBody string) (sdk.Result, string, string) {
	t.Helper()
	var mu sync.Mutex
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/repositories/npm":
			writeHTTPTestBody(t, w, `{"key":"npm","rclass":"virtual","packageType":"npm"}`)
		case "/artifactory/api/search/aql":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read AQL body: %v", err)
			}
			mu.Lock()
			query = string(raw)
			mu.Unlock()
			writeHTTPTestBody(t, w, aqlBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var logBuf bytes.Buffer
	handler := Handler{
		Getenv: func(k string) string {
			return map[string]string{"ARTIFACTORY_USER": "scanner", "ARTIFACTORY_PASS": "not-a-real-secret"}[k]
		},
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
		Log:      &logBuf,
	}
	const scopeID = "artifactory://jfrog.invalid/npm"
	res := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":       "jfrog",
			"ecosystem":      "npm",
			"registry":       server.URL + "/artifactory/api/npm/npm",
			"api_url":        server.URL + "/artifactory",
			"repository":     "npm",
			"discovery_mode": "artifactory_aql",
			"scope_id":       scopeID,
			"visibility":     "private",
			"package_limit":  10,
			"version_limit":  5,
			"username_env":   "ARTIFACTORY_USER",
			"password_env":   "ARTIFACTORY_PASS",
		}),
	})
	mu.Lock()
	defer mu.Unlock()
	return res, query, logBuf.String()
}

// TestArtifactoryAQLNPMLiveLayouts is the regression for the live Artifactory
// failure: .npm index files and the local "@scope/pkg/-/@scope" tarball path
// produced the package names ".npm" and "@acme", and "@acme" fails npm
// identity normalization, so the whole claim ended terminal invalid_evidence.
func TestArtifactoryAQLNPMLiveLayouts(t *testing.T) {
	t.Parallel()

	res, query, logs := runArtifactoryNPMLayout(t, artifactoryNPMLayoutAQL)
	if res.State != sdk.ResultComplete {
		t.Fatalf("State=%q, want complete (statuses=%+v, logs=%s)", res.State, res.Statuses, logs)
	}
	assertFactsDecodeAll(t, res.Facts)
	if _, err := sdk.NewValidator(Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult: %v", err)
	}

	var pkgIDs, versionKeys, artifactPaths []string
	for _, f := range res.Facts {
		switch f.Kind {
		case FactKindPackage:
			pkgIDs = append(pkgIDs, mustPayloadString(t, f.Payload, "package_id"))
		case FactKindPackageVersion:
			versionKeys = append(versionKeys, mustPayloadString(t, f.Payload, "version_id"))
		case FactKindPackageArtifact:
			artifactPaths = append(artifactPaths, mustPayloadString(t, f.Payload, "artifact_path"))
		}
	}
	slices.Sort(pkgIDs)
	slices.Sort(versionKeys)
	slices.Sort(artifactPaths)

	wantSuffixes := []string{"/@acme/lib-loc", "/@smithy/core", "/lodash"}
	if len(pkgIDs) != len(wantSuffixes) {
		t.Fatalf("package_ids=%v, want %d packages", pkgIDs, len(wantSuffixes))
	}
	for i, id := range pkgIDs {
		if !strings.HasPrefix(id, "npm://") || !strings.HasSuffix(id, wantSuffixes[i]) {
			t.Fatalf("package_ids=%v, want npm:// ids ending %v", pkgIDs, wantSuffixes)
		}
	}
	for _, id := range pkgIDs {
		if strings.Contains(id, ".npm") {
			t.Fatalf("package_ids=%v must not contain the internal .npm index", pkgIDs)
		}
	}
	for _, want := range []string{"/@acme/lib-loc@1.57.0", "/@smithy/core@3.42.1", "/lodash@4.17.21"} {
		if !slices.ContainsFunc(versionKeys, func(k string) bool { return strings.HasSuffix(k, want) }) {
			t.Fatalf("versions=%v, want one ending %q", versionKeys, want)
		}
	}
	if len(versionKeys) != 3 {
		t.Fatalf("versions=%v, want exactly 3", versionKeys)
	}
	wantArtifacts := []string{
		"@acme/lib-loc/-/@acme/lib-loc-1.57.0.tgz",
		"@smithy/core/-/core-3.42.1.tgz",
		"lodash/-/lodash-4.17.21.tgz",
	}
	if !slices.Equal(artifactPaths, wantArtifacts) {
		t.Fatalf("artifact paths=%v, want %v", artifactPaths, wantArtifacts)
	}

	if !strings.Contains(query, `"$or":[{"name":{"$match":"*.tgz"}},{"name":{"$match":"*.tar.gz"}}]`) {
		t.Fatalf("AQL query %q must restrict npm items to .tgz or .tar.gz tarballs", query)
	}
	if !strings.Contains(query, `"path":{"$nmatch":".npm*"}`) {
		t.Fatalf("AQL query %q must exclude Artifactory internal dot directories", query)
	}
}

// TestArtifactoryAQLNPMMetadataOnlyWindow pins that a window holding only
// .npm index files yields no package facts instead of a ".npm" package or a
// terminal invalid_evidence result.
func TestArtifactoryAQLNPMMetadataOnlyWindow(t *testing.T) {
	t.Parallel()

	res, _, logs := runArtifactoryNPMLayout(t, artifactoryNPMMetadataOnlyAQL)
	if res.State != sdk.ResultComplete {
		t.Fatalf("State=%q, want complete (statuses=%+v, logs=%s)", res.State, res.Statuses, logs)
	}
	for _, f := range res.Facts {
		switch f.Kind {
		case FactKindRepositoryHosting:
		default:
			t.Fatalf("unexpected fact kind %q from metadata-only window: %+v", f.Kind, f.Payload)
		}
	}
}

func TestParseArtifactoryNPMCoords(t *testing.T) {
	t.Parallel()

	cases := []struct {
		path, file, wantName, wantVersion string
	}{
		{"@smithy/core/-", "core-3.42.1.tgz", "@smithy/core", "3.42.1"},
		{"@acme/lib-loc/-/@acme", "lib-loc-1.57.0.tgz", "@acme/lib-loc", "1.57.0"},
		{"lodash/-", "lodash-4.17.21.tgz", "lodash", "4.17.21"},
		{"@acme/lib-loc/-/@acme", "lib-loc-2.0.0-rc.1.tgz", "@acme/lib-loc", "2.0.0-rc.1"},
		{"left-pad/-", "left-pad-1.3.0.tar.gz", "left-pad", "1.3.0"},
		{".npm/@acme/lib-loc", "package.json", "", ""},
		{".npm/@acme/lib-loc/@acme", "lib-loc-1.57.0.json", "", ""},
		{".npm/lodash", "lodash-4.17.21.tgz", "", ""},
		{"lodash/-", "lodash-4.17.21.json", "", ""},
		{"lodash/-", "lodash-4.17.21.tgz.sha1", "", ""},
		{"@acme/-", "acme-1.0.0.tgz", "", ""},
		{"", "orphan-1.0.0.tgz", "orphan", "1.0.0"},
		{"base64-js/-", "base64-js-1.5.1.tgz", "base64-js", "1.5.1"},
		{"lib-2fa/-", "lib-2fa-1.0.0.tgz", "lib-2fa", "1.0.0"},
		{"@acme/lib-2fa/-/@acme", "lib-2fa-1.0.0.tgz", "@acme/lib-2fa", "1.0.0"},
		{"@acme/lib-loc/-/@other", "lib-loc-1.0.0.tgz", "", ""},
		{"@acme/lib-loc", "lib-loc-1.0.0.tgz", "", ""},
	}
	for _, tc := range cases {
		name, ns, ver := parseArtifactoryArtifactCoords(EcosystemNPM, tc.path, tc.file)
		if name != tc.wantName || ns != "" || ver != tc.wantVersion {
			t.Errorf("parse(%q,%q)=(%q,%q,%q), want (%q,\"\",%q)", tc.path, tc.file, name, ns, ver, tc.wantName, tc.wantVersion)
		}
	}
}

// TestArtifactoryCatalogDropsItemsWithInvalidIdentity pins end-to-end through
// Handler.Handle and Contract().ValidateResult that an item whose path yields
// a name the ecosystem rejects is dropped with a malformed_metadata warning
// (ResultPartial) instead of failing the whole claim at bound_metadata.
func TestArtifactoryCatalogDropsItemsWithInvalidIdentity(t *testing.T) {
	t.Parallel()

	const composerAQL = `{"results":[{"repo":"composer-local","path":"vendor","name":"vendor-1.0.0.zip","type":"file","size":100,"modified":"2026-05-01T00:00:00Z"}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/repositories/composer-local":
			writeHTTPTestBody(t, w, `{"key":"composer-local","rclass":"local","packageType":"composer"}`)
		case "/artifactory/api/search/aql":
			writeHTTPTestBody(t, w, composerAQL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	const scopeID = "artifactory://jfrog.invalid/composer-local"
	res := (Handler{
		Provider: HTTPMetadataProvider{Client: server.Client()},
		Now:      func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}).Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(scopeID),
		Contract:        Contract(),
		Config: testConfig(map[string]any{
			"provider":       "jfrog",
			"ecosystem":      "composer",
			"registry":       server.URL + "/artifactory/composer-local",
			"api_url":        server.URL + "/artifactory",
			"repository":     "composer-local",
			"discovery_mode": "artifactory_aql",
			"scope_id":       scopeID,
			"visibility":     "public",
			"package_limit":  10,
		}),
	})
	if res.State != sdk.ResultPartial {
		t.Fatalf("State=%q, want partial for quarantined invalid identity (statuses=%+v)", res.State, res.Statuses)
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult(partial) = %v", err)
	}
	assertFactsDecodeAll(t, res.Facts)
	var warningCount int
	for _, f := range res.Facts {
		if f.Kind == FactKindPackage {
			t.Fatalf("unexpected package fact %+v for invalid composer identity", f.Payload)
		}
		if f.Kind == FactKindWarning {
			warningCount++
			if got := f.Payload["warning_code"]; got != warningCodeMalformedMetadata {
				t.Fatalf("warning_code=%v, want %q", got, warningCodeMalformedMetadata)
			}
			if msg, ok := f.Payload["message"].(string); !ok || !strings.Contains(msg, "vendor/vendor-1.0.0.zip") {
				t.Fatalf("warning message=%q, want vendor/vendor-1.0.0.zip", msg)
			}
		}
	}
	if warningCount != 1 {
		t.Fatalf("warning facts=%d, want 1", warningCount)
	}
}
