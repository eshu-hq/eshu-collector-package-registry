// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

// cleanETag returns raw trimmed when it can ride in a cursor and an HTTP
// header: non-empty, within the cursor wire bound, and free of CR, LF, and NUL.
// Anything else returns empty so a bad tag is dropped instead of failing the
// claim at encode time.
func cleanETag(raw string) string {
	etag := strings.TrimSpace(raw)
	if etag == "" || len(etag) > scopecursor.MaxETagBytes || strings.ContainsAny(etag, "\x00\r\n") {
		return ""
	}
	return etag
}

// conditionalRejected reports whether err is the registry refusing a
// conditional request: 412 Precondition Failed or 410 Gone. Either one falls
// back to one unconditional fetch.
func conditionalRejected(err error) bool {
	var failure RegistryFailure
	if !errors.As(err, &failure) {
		return false
	}
	return failure.StatusCode == http.StatusPreconditionFailed || failure.StatusCode == http.StatusGone
}

// fetchExplicitMetadataURL is the single-request registry read. When the target
// carries a stored ETag it sends If-None-Match; a 412 or 410 answer retries
// exactly once without the header, so a registry that mishandles conditionals
// still yields a full read.
func (p HTTPMetadataProvider) fetchExplicitMetadataURL(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	ifNoneMatch := cleanETag(target.IfNoneMatch)
	document, err := p.fetchExplicit(ctx, target, ifNoneMatch)
	if err != nil && ifNoneMatch != "" && conditionalRejected(err) {
		return p.fetchExplicit(ctx, target, "")
	}
	return document, err
}

func (p HTTPMetadataProvider) fetchExplicit(ctx context.Context, target FetchTarget, ifNoneMatch string) (MetadataDocument, error) {
	metadataURL := strings.TrimSpace(target.MetadataURL)
	if metadataURL == "" {
		return MetadataDocument{}, fmt.Errorf("metadata_url is required")
	}
	client := p.httpClientForTarget(target)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("build package metadata request: %w", err)
	}
	request.Header.Set("Accept", metadataAcceptHeader(target.Base.Ecosystem))
	if ifNoneMatch != "" {
		request.Header.Set("If-None-Match", ifNoneMatch)
	}
	if shouldAttachCredentials(target, request.URL) {
		if strings.TrimSpace(target.BearerToken) != "" {
			request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(target.BearerToken))
		} else if strings.TrimSpace(target.Username) != "" || target.Password != "" {
			request.SetBasicAuth(strings.TrimSpace(target.Username), target.Password)
		}
	}

	startedAt := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return MetadataDocument{}, RegistryFailure{
			Class: classifyTransportFailureClass(err), Operation: "fetch_metadata", Cause: err,
		}
	}
	defer func() {
		// The body is consumed end-to-end before Close; a close error
		// carries no recovery action, so it is checked here and dropped.
		if cerr := response.Body.Close(); cerr != nil {
			return
		}
	}()
	if ifNoneMatch != "" && response.StatusCode == http.StatusNotModified {
		return MetadataDocument{
			SourceURI:    safeSourceURI(metadataURL),
			DocumentType: string(target.Base.Ecosystem),
			ObservedAt:   startedAt.UTC(),
			ETag:         cleanETag(response.Header.Get("ETag")),
			NotModified:  true,
		}, nil
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var cause error
		if response.StatusCode == http.StatusTooManyRequests {
			cause = ErrRateLimited
		}
		return MetadataDocument{}, RegistryFailure{
			Class:      registryFailureClassForHTTPStatus(response.StatusCode),
			Operation:  "fetch_metadata",
			StatusCode: response.StatusCode,
			RetryAfter: parseRetryAfterHeader(response.Header.Get("Retry-After")),
			Cause:      cause,
		}
	}
	body, err := readBoundedMetadata(response.Body)
	if err != nil {
		return MetadataDocument{}, err
	}
	return MetadataDocument{
		Body:         body,
		SourceURI:    safeSourceURI(metadataURL),
		DocumentType: string(target.Base.Ecosystem),
		ObservedAt:   startedAt.UTC(),
		ETag:         cleanETag(response.Header.Get("ETag")),
	}, nil
}
