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
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
)

const (
	conformanceRegistryHost  = "registry.example.test"
	conformanceFixtureRel    = "testdata/conformance/producer-fixture.json"
	conformanceFixturePinRel = "testdata/conformance/producer-fixture.pin.json"
	conformanceTokenEnvKey   = "CONFORMANCE_REGISTRY_TOKEN"
	conformanceSyntheticTok  = "conformance-synthetic-secret-value-001"
)

// placeholderHostRoundTripper routes outbound HTTPS requests for the
// deterministic placeholder host to the local httptest.Server and fails closed
// on any other host so conformance tests never touch the network.
type placeholderHostRoundTripper struct {
	placeholderHost string
	targetURL       *url.URL
	base            http.RoundTripper
}

func (rt placeholderHostRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.Hostname() != rt.placeholderHost {
		return nil, fmt.Errorf("unexpected outbound conformance request to %v", req.URL)
	}
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = rt.targetURL.Scheme
	cloned.URL.Host = rt.targetURL.Host
	cloned.Host = rt.targetURL.Host
	return rt.base.RoundTrip(cloned)
}

func newConformanceHTTPClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) error = %v", srv.URL, err)
	}
	return &http.Client{
		Transport: placeholderHostRoundTripper{
			placeholderHost: conformanceRegistryHost,
			targetURL:       parsed,
			base:            srv.Client().Transport,
		},
	}
}

func conformanceFixedNow() time.Time {
	return time.Date(2026, time.January, 15, 12, 0, 0, 0, time.UTC)
}

func conformanceClaim(scopeID string) sdk.Claim {
	return sdk.Claim{
		ComponentID:   ComponentID,
		CollectorKind: CollectorKind,
		InstanceID:    "package-registry-conformance-1",
		SourceSystem:  SourceSystem,
		Scope: sdk.Scope{
			ID:   scopeID,
			Kind: CollectorKind,
		},
		SourceRunID:  "run-conformance-1",
		GenerationID: "gen-conformance-1",
		WorkItemID:   "work-conformance-1",
		FencingToken: "fence-1",
		Attempt:      1,
		Deadline:     conformanceFixedNow().Add(5 * time.Minute),
		ConfigHandle: "component-config:package-registry",
	}
}

func conformanceArtifactoryPyPIBody() []byte {
	return []byte(`{
  "provider": "jfrog",
  "repository": "pypi-local",
  "repository_type": "local",
  "package_type": "pypi",
  "upstream_id": "pypi-upstream",
  "upstream_url": "https://upstream.example.test/simple",
  "metadata": {
    "info": {
      "name": "example-pkg",
      "version": "1.2.0",
      "license": "MIT",
      "requires_dist": [
        "requests>=2.31.0,<3.0"
      ],
      "project_urls": {
        "Source": "https://git.example.test/acme/example-pkg"
      }
    },
    "releases": {
      "1.2.0": [
        {
          "packagetype": "bdist_wheel",
          "url": "https://registry.example.test/artifactory/pypi-local/example-pkg/example_pkg-1.2.0-py3-none-any.whl",
          "filename": "example_pkg-1.2.0-py3-none-any.whl",
          "size": 12345,
          "upload_time_iso_8601": "2026-01-10T08:00:00Z",
          "yanked": false,
          "digests": {
            "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          }
        }
      ],
      "1.1.0": [
        {
          "packagetype": "sdist",
          "url": "https://registry.example.test/artifactory/pypi-local/example-pkg/example_pkg-1.1.0.tar.gz",
          "filename": "example_pkg-1.1.0.tar.gz",
          "size": 9876,
          "upload_time_iso_8601": "2025-12-01T08:00:00Z",
          "yanked": false,
          "digests": {
            "sha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
          }
        }
      ]
    },
    "vulnerabilities": [
      {
        "id": "GHSA-0000-0000-0001",
        "aliases": ["CVE-2025-00001"],
        "details": "Example advisory detail for conformance fixture.",
        "fixed_in": ["1.2.0"],
        "link": "https://advisories.example.test/GHSA-0000-0000-0001",
        "source": "osv",
        "summary": "Example advisory summary"
      }
    ]
  }
}`)
}

func conformanceGenericBody() []byte {
	return []byte(`{
  "provider": "jfrog",
  "repository": "generic-local",
  "repository_type": "local",
  "name": "demo-tool",
  "namespace": "acme",
  "version": "2.0.0",
  "visibility": "public",
  "source_url": "https://git.example.test/acme/demo-tool",
  "artifacts": [
    {
      "key": "demo-tool-2.0.0.tar.gz",
      "url": "https://registry.example.test/generic-local/acme/demo-tool-2.0.0.tar.gz",
      "path": "acme/demo-tool-2.0.0.tar.gz",
      "type": "tarball",
      "size": 4096,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "events": [
    {
      "event_key": "publish-2.0.0",
      "event_type": "published",
      "artifact_key": "demo-tool-2.0.0.tar.gz",
      "actor": "release-bot",
      "message": "Published demo-tool 2.0.0",
      "occurred_at": "2026-01-12T10:00:00Z"
    }
  ]
}`)
}

func conformancePyPIWarningBody() []byte {
	return []byte(`{
  "info": {
    "name": "example-pkg",
    "version": "1.2.0",
    "license": "MIT"
  },
  "releases": {
    "1.2.0": [
      {
        "packagetype": "bdist_wheel",
        "url": "https://registry.example.test/pypi/example-pkg/example_pkg-1.2.0-py3-none-any.whl",
        "filename": "example_pkg-1.2.0-py3-none-any.whl",
        "size": 12345,
        "upload_time_iso_8601": "2026-01-10T08:00:00Z",
        "yanked": false,
        "digests": {
          "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }
      }
    ],
    "1.1.0": [
      {
        "packagetype": "sdist",
        "url": "https://registry.example.test/pypi/example-pkg/example_pkg-1.1.0.tar.gz",
        "filename": "example_pkg-1.1.0.tar.gz",
        "size": 9876,
        "upload_time_iso_8601": "2025-12-01T08:00:00Z",
        "yanked": false,
        "digests": {
          "sha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        }
      }
    ]
  }
}`)
}

// TestProducerFixtureConformance exercises the real Handler.Handle and
// HTTPMetadataProvider pipeline against a local httptest.Server routed via a
// placeholder HTTPS host, proving:
//   - every declared package_registry.* fact kind has a pinned JSON Schema in
//     factschema/fixturepack and validates against it (zero unschematized kinds),
//   - Contract() validation passes,
//   - two consecutive Collect runs are byte-for-byte deterministic,
//   - synthetic credentials are sent to the registry and completely absent from
//     the canonicalized result,
//   - all URLs use placeholder domains (EnforcePlaceholderHosts), and
//   - the committed producer fixture and pin match byte-for-byte.
func TestProducerFixtureConformance(t *testing.T) {
	t.Parallel()

	schemas := fixturepack.Schemas()
	for _, kind := range FactKinds() {
		if _, ok := fixturepack.SchemaFor(kind); !ok {
			t.Fatalf("factschema/fixturepack is missing schema for declared fact kind %q", kind)
		}
	}

	var authHeaderCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/pypi/pypi-local/example-pkg/json":
			if got := r.Header.Get("Authorization"); got != "Bearer "+conformanceSyntheticTok {
				http.Error(w, "missing expected bearer token", http.StatusUnauthorized)
				return
			}
			authHeaderCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"conformance-etag-v1"`)
			if _, err := w.Write(conformanceArtifactoryPyPIBody()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case "/generic/acme/demo-tool/metadata.json":
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(conformanceGenericBody()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case "/pypi/example-pkg/json":
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(conformancePyPIWarningBody()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	provider := HTTPMetadataProvider{Client: newConformanceHTTPClient(t, srv)}
	contract := Contract()
	verifiedKinds := map[string]struct{}{}

	// Primary committed fixture: Artifactory-wrapped PyPI package emitting 7
	// core fact kinds under ResultComplete with bearer-token redaction proof.
	primaryScope := "pypi://registry.example.test/pypi-local/example-pkg"
	primaryReq := Request{
		Claim: conformanceClaim(primaryScope),
		Config: map[string]any{
			"targets": []map[string]any{
				{
					"provider":         "jfrog",
					"ecosystem":        "pypi",
					"registry":         "https://" + conformanceRegistryHost + "/artifactory/pypi-local",
					"scope_id":         primaryScope,
					"packages":         []string{"example-pkg"},
					"package_limit":    5,
					"version_limit":    5,
					"visibility":       "private",
					"metadata_url":     "https://" + conformanceRegistryHost + "/artifactory/api/pypi/pypi-local/example-pkg/json",
					"document_format":  DocumentFormatArtifactoryPackage,
					"auth_mode":        "token_env",
					"bearer_token_env": conformanceTokenEnvKey,
				},
			},
		},
	}

	handler := Handler{
		Getenv: func(key string) string {
			if key == conformanceTokenEnvKey {
				return conformanceSyntheticTok
			}
			return ""
		},
		Now:      conformanceFixedNow,
		Provider: provider,
	}

	committedJSON, err := os.ReadFile(repoFile(t, conformanceFixtureRel))
	if err != nil {
		t.Fatalf("read committed producer fixture %s: %v", conformanceFixtureRel, err)
	}
	committedPinBytes, err := os.ReadFile(repoFile(t, conformanceFixturePinRel))
	if err != nil {
		t.Fatalf("read committed producer fixture pin %s: %v", conformanceFixturePinRel, err)
	}
	var committedPin conformance.ProducerFixturePin
	if err := json.Unmarshal(committedPinBytes, &committedPin); err != nil {
		t.Fatalf("decode %s: %v", conformanceFixturePinRel, err)
	}
	if committedPin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin schema_version = %q, want %q", committedPin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}

	primaryArtifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: conformance.ProducerFixtureOptions{
			PayloadSchemas:          schemas,
			Contract:                &contract,
			EnforcePlaceholderHosts: true,
		},
		Collect: func() (sdk.Result, error) {
			res := handler.Handle(context.Background(), primaryReq)
			if res.State != sdk.ResultComplete {
				return sdk.Result{}, fmt.Errorf("primary collect state = %q, want %q", res.State, sdk.ResultComplete)
			}
			return res, nil
		},
		CommittedJSON:   committedJSON,
		CommittedSHA256: committedPin.SHA256,
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture(primary) error = %v", err)
	}
	if authHeaderCount.Load() != 2 {
		t.Fatalf("registry received %d authenticated requests, want 2 (two determinism runs)", authHeaderCount.Load())
	}
	if bytes.Contains(primaryArtifact.CanonicalJSON, []byte(conformanceSyntheticTok)) {
		t.Fatal("canonicalized producer fixture leaked synthetic bearer token")
	}
	wantPin := primaryArtifact.Pin(filepath.ToSlash(conformanceFixtureRel))
	if !reflect.DeepEqual(committedPin, wantPin) {
		t.Fatalf("committed pin = %+v, want %+v", committedPin, wantPin)
	}
	for _, kind := range primaryArtifact.FactKinds {
		verifiedKinds[kind] = struct{}{}
	}

	// Supplemental real Collect() scenarios covering the remaining declared
	// fact kinds (package_registry.registry_event and package_registry.warning)
	// so every single kind in Contract() is verified end-to-end.
	genericScope := "generic://registry.example.test/acme/demo-tool"
	genericReq := Request{
		Claim: conformanceClaim(genericScope),
		Config: map[string]any{
			"targets": []map[string]any{
				{
					"provider":        "jfrog",
					"ecosystem":       "generic",
					"registry":        "https://" + conformanceRegistryHost + "/generic-local",
					"scope_id":        genericScope,
					"namespace":       "acme",
					"packages":        []string{"demo-tool"},
					"package_limit":   5,
					"version_limit":   5,
					"visibility":      "public",
					"metadata_url":    "https://" + conformanceRegistryHost + "/generic/acme/demo-tool/metadata.json",
					"document_format": DocumentFormatNative,
				},
			},
		},
	}
	genericArtifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: conformance.ProducerFixtureOptions{
			PayloadSchemas:          schemas,
			Contract:                &contract,
			EnforcePlaceholderHosts: true,
		},
		Collect: func() (sdk.Result, error) {
			res := handler.Handle(context.Background(), genericReq)
			if res.State != sdk.ResultComplete {
				return sdk.Result{}, fmt.Errorf("generic collect state = %q, want %q", res.State, sdk.ResultComplete)
			}
			return res, nil
		},
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture(generic) error = %v", err)
	}
	for _, kind := range genericArtifact.FactKinds {
		verifiedKinds[kind] = struct{}{}
	}

	warningScope := "pypi://registry.example.test/example-pkg-truncated"
	warningReq := Request{
		Claim: conformanceClaim(warningScope),
		Config: map[string]any{
			"targets": []map[string]any{
				{
					"provider":        "pypi",
					"ecosystem":       "pypi",
					"registry":        "https://" + conformanceRegistryHost,
					"scope_id":        warningScope,
					"packages":        []string{"example-pkg"},
					"package_limit":   5,
					"version_limit":   1,
					"visibility":      "public",
					"metadata_url":    "https://" + conformanceRegistryHost + "/pypi/example-pkg/json",
					"document_format": DocumentFormatNative,
				},
			},
		},
	}
	warningArtifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: conformance.ProducerFixtureOptions{
			PayloadSchemas:          schemas,
			Contract:                &contract,
			EnforcePlaceholderHosts: true,
		},
		Collect: func() (sdk.Result, error) {
			res := handler.Handle(context.Background(), warningReq)
			if res.State != sdk.ResultPartial {
				return sdk.Result{}, fmt.Errorf("warning collect state = %q, want %q", res.State, sdk.ResultPartial)
			}
			return res, nil
		},
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture(warning) error = %v", err)
	}
	for _, kind := range warningArtifact.FactKinds {
		verifiedKinds[kind] = struct{}{}
	}

	gotAll := make([]string, 0, len(verifiedKinds))
	for kind := range verifiedKinds {
		gotAll = append(gotAll, kind)
	}
	sort.Strings(gotAll)

	wantAll := append([]string(nil), FactKinds()...)
	sort.Strings(wantAll)
	if !reflect.DeepEqual(gotAll, wantAll) {
		t.Fatalf("verified fact kinds = %v, want all declared kinds %v", gotAll, wantAll)
	}
}
