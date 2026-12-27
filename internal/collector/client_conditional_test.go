// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// conditionalServer scripts one registry endpoint: respond maps the request
// number (1-based) and its If-None-Match to a status and ETag.
type conditionalServer struct {
	mu      sync.Mutex
	seen    []string
	auth    []string
	respond func(n int, ifNoneMatch string) (status int, etag string)
}

func (c *conditionalServer) handler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.seen = append(c.seen, r.Header.Get("If-None-Match"))
		c.auth = append(c.auth, r.Header.Get("Authorization"))
		n := len(c.seen)
		c.mu.Unlock()
		status, etag := c.respond(n, r.Header.Get("If-None-Match"))
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			if _, err := w.Write([]byte(body)); err != nil {
				return
			}
		}
	}
}

func fetchFrom(t *testing.T, server *httptest.Server, ifNoneMatch string) (MetadataDocument, error) {
	t.Helper()
	target := FetchTarget{
		Base:        TargetConfig{Ecosystem: EcosystemNPM},
		MetadataURL: server.URL + "/left-pad",
		IfNoneMatch: ifNoneMatch,
	}
	return HTTPMetadataProvider{Client: server.Client()}.FetchMetadata(context.Background(), target)
}

func TestHTTPFetchCapturesETagAndSendsNoConditionalByDefault(t *testing.T) {
	t.Parallel()

	script := &conditionalServer{respond: func(int, string) (int, string) { return http.StatusOK, `"abc"` }}
	server := httptest.NewServer(script.handler(`{"name":"left-pad"}`))
	t.Cleanup(server.Close)

	document, err := fetchFrom(t, server, "")
	if err != nil {
		t.Fatalf("FetchMetadata() error = %v", err)
	}
	if document.ETag != `"abc"` || document.NotModified || len(document.Body) == 0 {
		t.Fatalf("document = %+v, want the body and the ETag", document)
	}
	if script.seen[0] != "" {
		t.Fatalf("If-None-Match = %q, want none without a stored ETag", script.seen[0])
	}
}

func TestHTTPFetch304ShortCircuits(t *testing.T) {
	t.Parallel()

	script := &conditionalServer{respond: func(_ int, inm string) (int, string) {
		if inm == `"abc"` {
			return http.StatusNotModified, `"abc"`
		}
		return http.StatusOK, `"abc"`
	}}
	server := httptest.NewServer(script.handler(`{"name":"left-pad"}`))
	t.Cleanup(server.Close)

	document, err := fetchFrom(t, server, `"abc"`)
	if err != nil {
		t.Fatalf("FetchMetadata() error = %v", err)
	}
	if !document.NotModified || len(document.Body) != 0 || document.ETag != `"abc"` {
		t.Fatalf("document = %+v, want NotModified with no body", document)
	}
	if len(script.seen) != 1 || script.seen[0] != `"abc"` {
		t.Fatalf("requests = %q, want exactly one carrying the stored ETag", script.seen)
	}
}

func TestHTTPFetchFallsBackOnceWhenConditionalRejected(t *testing.T) {
	t.Parallel()

	for _, rejected := range []int{http.StatusPreconditionFailed, http.StatusGone} {
		t.Run(http.StatusText(rejected), func(t *testing.T) {
			t.Parallel()

			script := &conditionalServer{respond: func(_ int, inm string) (int, string) {
				if inm != "" {
					return rejected, ""
				}
				return http.StatusOK, `"fresh"`
			}}
			server := httptest.NewServer(script.handler(`{"name":"left-pad"}`))
			t.Cleanup(server.Close)

			document, err := fetchFrom(t, server, `"stale"`)
			if err != nil {
				t.Fatalf("FetchMetadata() error = %v", err)
			}
			if document.NotModified || document.ETag != `"fresh"` || len(document.Body) == 0 {
				t.Fatalf("document = %+v, want a full unconditional read", document)
			}
			if len(script.seen) != 2 || script.seen[0] != `"stale"` || script.seen[1] != "" {
				t.Fatalf("requests = %q, want one conditional then one unconditional", script.seen)
			}
		})
	}
}

func TestHTTPFetchGoneOnUnconditionalRetryStopsAfterTwoRequests(t *testing.T) {
	t.Parallel()

	script := &conditionalServer{respond: func(int, string) (int, string) { return http.StatusGone, "" }}
	server := httptest.NewServer(script.handler(""))
	t.Cleanup(server.Close)

	_, err := fetchFrom(t, server, `"stale"`)
	var failure RegistryFailure
	if err == nil || !errorsAs(err, &failure) || failure.StatusCode != http.StatusGone {
		t.Fatalf("err = %v, want the 410 failure", err)
	}
	if len(script.seen) != 2 {
		t.Fatalf("requests = %d, want exactly 2 (no retry loop)", len(script.seen))
	}
}

func TestHTTPFetchUnsolicited304IsStillAFailure(t *testing.T) {
	t.Parallel()

	script := &conditionalServer{respond: func(int, string) (int, string) { return http.StatusNotModified, `"abc"` }}
	server := httptest.NewServer(script.handler(""))
	t.Cleanup(server.Close)

	if _, err := fetchFrom(t, server, ""); err == nil {
		t.Fatal("a 304 to an unconditional request must stay an error")
	}
}

func TestHTTPFetchOtherErrorsDoNotRetry(t *testing.T) {
	t.Parallel()

	script := &conditionalServer{respond: func(int, string) (int, string) { return http.StatusServiceUnavailable, "" }}
	server := httptest.NewServer(script.handler(""))
	t.Cleanup(server.Close)

	if _, err := fetchFrom(t, server, `"stale"`); err == nil {
		t.Fatal("503 must fail")
	}
	if len(script.seen) != 1 {
		t.Fatalf("requests = %d, want 1: only 410 and 412 retry", len(script.seen))
	}
}

func TestHTTPFetchDropsUnusableETag(t *testing.T) {
	t.Parallel()

	script := &conditionalServer{respond: func(int, string) (int, string) {
		return http.StatusOK, `"` + strings.Repeat("e", 600) + `"`
	}}
	server := httptest.NewServer(script.handler(`{"name":"left-pad"}`))
	t.Cleanup(server.Close)

	document, err := fetchFrom(t, server, "")
	if err != nil {
		t.Fatalf("FetchMetadata() error = %v", err)
	}
	if document.ETag != "" {
		t.Fatalf("ETag = %d bytes, want it dropped above the cursor bound", len(document.ETag))
	}
}

func TestHTTPFetchNativeNPMAndPyPIPassStoredETagThrough(t *testing.T) {
	t.Parallel()

	for _, ecosystem := range []Ecosystem{EcosystemNPM, EcosystemPyPI} {
		t.Run(string(ecosystem), func(t *testing.T) {
			t.Parallel()

			script := &conditionalServer{respond: func(_ int, inm string) (int, string) {
				if inm == `"n1"` {
					return http.StatusNotModified, `"n1"`
				}
				return http.StatusOK, `"n1"`
			}}
			server := httptest.NewServer(script.handler(`{}`))
			t.Cleanup(server.Close)
			target := FetchTarget{
				Base:        TargetConfig{Ecosystem: ecosystem, Packages: []string{"left-pad"}, Registry: server.URL},
				RegistryURL: server.URL,
				IfNoneMatch: `"n1"`,
			}
			document, err := HTTPMetadataProvider{Client: server.Client()}.FetchMetadata(context.Background(), target)
			if err != nil || !document.NotModified {
				t.Fatalf("document = %+v, err = %v, want NotModified through the native URL path", document, err)
			}
		})
	}
}

func TestCleanETag(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("e", 513)
	cases := map[string]string{
		`"abc"`:                  `"abc"`,
		`  W/"weak"  `:           `W/"weak"`,
		"":                       "",
		"   ":                    "",
		long:                     "",
		"a\r\nb":                 "",
		"a\x00b":                 "",
		strings.Repeat("e", 512): strings.Repeat("e", 512),
	}
	for raw, want := range cases {
		if got := cleanETag(raw); got != want {
			t.Errorf("cleanETag(%.20q) = %.20q, want %.20q", raw, got, want)
		}
	}
}
