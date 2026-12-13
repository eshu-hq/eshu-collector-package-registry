// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

func (p HTTPMetadataProvider) doRequest(
	ctx context.Context,
	target FetchTarget,
	method string,
	rawURL string,
	acceptHeader string,
	contentType string,
	body []byte,
) ([]byte, int, http.Header, error) {
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		return nil, 0, nil, fmt.Errorf("request URL is required")
	}
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, trimmedURL, bodyReader)
	if err != nil {
		return nil, 0, nil, RegistryFailure{
			Class:     RegistryFailureTerminal,
			Operation: "build_request",
		}
	}
	if acceptHeader != "" {
		req.Header.Set("Accept", acceptHeader)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if shouldAttachCredentials(target, req.URL) {
		if strings.TrimSpace(target.BearerToken) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(target.BearerToken))
		} else if strings.TrimSpace(target.Username) != "" || target.Password != "" {
			req.SetBasicAuth(strings.TrimSpace(target.Username), target.Password)
		}
	}

	resp, err := p.httpClient().Do(req)
	if err != nil {
		class := RegistryFailureRetryable
		if errors.Is(err, context.Canceled) {
			class = RegistryFailureCanceled
		}
		return nil, 0, nil, RegistryFailure{
			Class:     class,
			Operation: "fetch_metadata",
			Cause:     err,
		}
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			return
		}
	}()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		var cause error
		if resp.StatusCode == http.StatusTooManyRequests {
			cause = ErrRateLimited
		}
		return nil, resp.StatusCode, resp.Header, RegistryFailure{
			Class:      registryFailureClassForHTTPStatus(resp.StatusCode),
			Operation:  "fetch_metadata",
			StatusCode: resp.StatusCode,
			RetryAfter: parseRetryAfterHeader(resp.Header.Get("Retry-After")),
			Cause:      cause,
		}
	}
	payload, err := readBoundedMetadata(resp.Body)
	if err != nil {
		if isMetadataTooLarge(err) {
			return nil, resp.StatusCode, resp.Header, err
		}
		class := RegistryFailureRetryable
		if errors.Is(err, context.Canceled) {
			class = RegistryFailureCanceled
		}
		return nil, resp.StatusCode, resp.Header, RegistryFailure{
			Class:     class,
			Operation: "read_metadata",
			Cause:     err,
		}
	}
	return payload, resp.StatusCode, resp.Header, nil
}

func (p HTTPMetadataProvider) fetchGoProxyMetadata(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	if len(target.Base.Packages) == 0 {
		return MetadataDocument{}, fmt.Errorf("gomod target requires at least one module name")
	}
	startedAt := time.Now().UTC()
	baseURL := registryBaseURL(target, "https://proxy.golang.org")
	module := strings.TrimSpace(target.Base.Packages[0])
	escaped := escapeGoModulePath(module)

	listBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, baseURL+"/"+escaped+"/@v/list", "text/plain, */*", "", nil)
	if err != nil {
		return MetadataDocument{}, err
	}
	rawLines := strings.Split(string(listBody), "\n")
	candidates := make([]PackageVersionObservation, 0, len(rawLines))
	seen := make(map[string]bool, len(rawLines))
	for _, line := range rawLines {
		ver := strings.TrimSpace(line)
		if ver == "" || seen[ver] {
			continue
		}
		seen[ver] = true
		candidates = append(candidates, PackageVersionObservation{Version: ver})
	}

	var warnings []catalogWarningEntry
	var latestInfo goModuleInfo
	latestBody, _, _, lErr := p.doRequest(ctx, target, http.MethodGet, baseURL+"/"+escaped+"/@latest", jsonMetadataAcceptHeader, "", nil)
	if lErr != nil {
		if shouldAbortSecondaryFetch(ctx, lErr) {
			return MetadataDocument{}, lErr
		}
		warnings = append(warnings, secondaryFetchWarning("gomod-latest:"+module, "go module @latest", lErr))
	} else if err := json.Unmarshal(latestBody, &latestInfo); err != nil {
		warnings = append(warnings, secondaryMalformedWarning("gomod-latest:"+module, "go module @latest"))
	} else if strings.TrimSpace(latestInfo.Version) != "" {
		lv := strings.TrimSpace(latestInfo.Version)
		if !seen[lv] {
			candidates = append(candidates, PackageVersionObservation{
				Version:     lv,
				PublishedAt: parseTimestamp(latestInfo.Time),
				Pinned:      true,
				IsLatestTag: true,
			})
			seen[lv] = true
		} else {
			for i := range candidates {
				if candidates[i].Version == lv {
					candidates[i].Pinned = true
					candidates[i].IsLatestTag = true
					candidates[i].PublishedAt = parseTimestamp(latestInfo.Time)
				}
			}
		}
	}

	selected, _ := rankVersionsForBounding(candidates, targetVersionLimit(target))
	selectedSet := make(map[string]bool, len(selected))
	for _, item := range selected {
		selectedSet[item.Version] = true
	}

	bundle := goModuleProxyBundle{Module: module, Warnings: warnings}
	for _, item := range candidates {
		ver := item.Version
		if !selectedSet[ver] {
			bundle.Versions = append(bundle.Versions, goModuleVersionEntry{
				Version: ver,
			})
			continue
		}
		var info goModuleInfo
		infoOK := false
		infoBody, _, _, iErr := p.doRequest(ctx, target, http.MethodGet, baseURL+"/"+escaped+"/@v/"+url.PathEscape(ver)+".info", jsonMetadataAcceptHeader, "", nil)
		if iErr != nil {
			if shouldAbortSecondaryFetch(ctx, iErr) {
				return MetadataDocument{}, iErr
			}
			bundle.Warnings = append(bundle.Warnings, secondaryFetchWarning("gomod-info:"+ver, "go module .info", iErr))
		} else if err := json.Unmarshal(infoBody, &info); err != nil {
			info = goModuleInfo{}
			bundle.Warnings = append(bundle.Warnings, secondaryMalformedWarning("gomod-info:"+ver, "go module .info"))
		} else {
			infoOK = true
		}
		if strings.TrimSpace(info.Version) == "" {
			info.Version = ver
		}
		modText := ""
		modOK := false
		modBody, _, _, mErr := p.doRequest(ctx, target, http.MethodGet, baseURL+"/"+escaped+"/@v/"+url.PathEscape(ver)+".mod", "text/plain, */*", "", nil)
		if mErr != nil {
			if shouldAbortSecondaryFetch(ctx, mErr) {
				return MetadataDocument{}, mErr
			}
			bundle.Warnings = append(bundle.Warnings, secondaryFetchWarning("gomod-mod:"+ver, "go module .mod", mErr))
		} else {
			modText = string(modBody)
			modOK = true
		}
		bundle.Versions = append(bundle.Versions, goModuleVersionEntry{
			Version:     ver,
			Info:        info,
			Mod:         modText,
			ZipURL:      baseURL + "/" + escaped + "/@v/" + url.PathEscape(ver) + ".zip",
			Pinned:      item.Pinned,
			IsLatestTag: item.IsLatestTag,
			Fetched:     infoOK && modOK,
		})
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode goproxy bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(baseURL + "/" + escaped + "/@v/list"),
		DocumentType: string(EcosystemGoModule),
		ObservedAt:   startedAt,
	}, nil
}

type mavenMetadataXML struct {
	GroupID    string             `xml:"groupId"`
	ArtifactID string             `xml:"artifactId"`
	Versioning mavenVersioningXML `xml:"versioning"`
}

type mavenVersioningXML struct {
	Latest   string   `xml:"latest"`
	Release  string   `xml:"release"`
	Versions []string `xml:"versions>version"`
}

func (p HTTPMetadataProvider) fetchMavenMetadata(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	if len(target.Base.Packages) == 0 {
		return MetadataDocument{}, fmt.Errorf("maven target requires artifact name")
	}
	groupID := strings.TrimSpace(target.Base.Namespace)
	artifactID := strings.TrimSpace(target.Base.Packages[0])
	if groupID == "" && strings.Contains(artifactID, ":") {
		parts := strings.SplitN(artifactID, ":", 2)
		groupID = strings.TrimSpace(parts[0])
		artifactID = strings.TrimSpace(parts[1])
	}
	if groupID == "" || artifactID == "" {
		return MetadataDocument{}, fmt.Errorf("maven target requires group_id and artifact_id")
	}

	startedAt := time.Now().UTC()
	baseURL := registryBaseURL(target, "https://repo.maven.apache.org/maven2")
	artifactBase := baseURL + "/" + strings.ReplaceAll(groupID, ".", "/") + "/" + url.PathEscape(artifactID)
	metaURL := artifactBase + "/maven-metadata.xml"

	metaBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, metaURL, xmlMetadataAcceptHeader, "", nil)
	if err != nil {
		return MetadataDocument{}, err
	}
	var meta mavenMetadataXML
	if err := xml.Unmarshal(metaBody, &meta); err != nil {
		return MetadataDocument{}, fmt.Errorf("parse maven-metadata.xml: %w", err)
	}

	releaseVer := strings.TrimSpace(meta.Versioning.Release)
	latestVer := strings.TrimSpace(meta.Versioning.Latest)
	candidates := make([]PackageVersionObservation, 0, len(meta.Versioning.Versions))
	seen := make(map[string]bool, len(meta.Versioning.Versions))
	for _, rawVer := range meta.Versioning.Versions {
		ver := strings.TrimSpace(rawVer)
		if ver == "" || seen[ver] {
			continue
		}
		seen[ver] = true
		candidates = append(candidates, PackageVersionObservation{
			Version:     ver,
			Pinned:      (releaseVer != "" && ver == releaseVer) || (latestVer != "" && ver == latestVer),
			IsLatestTag: ver == releaseVer || (releaseVer == "" && ver == latestVer),
		})
	}
	selected, _ := rankVersionsForBounding(candidates, targetVersionLimit(target))

	bundle := mavenLiveBundle{
		GroupID:    firstNonBlank(meta.GroupID, groupID),
		ArtifactID: firstNonBlank(meta.ArtifactID, artifactID),
		Latest:     latestVer,
		Release:    releaseVer,
	}
	for _, c := range candidates {
		bundle.Versions = append(bundle.Versions, c.Version)
	}
	for _, item := range selected {
		pomURL := artifactBase + "/" + url.PathEscape(item.Version) + "/" + url.PathEscape(artifactID+"-"+item.Version+".pom")
		pomBody, _, _, pomErr := p.doRequest(ctx, target, http.MethodGet, pomURL, xmlMetadataAcceptHeader, "", nil)
		if pomErr != nil {
			if shouldAbortSecondaryFetch(ctx, pomErr) {
				return MetadataDocument{}, pomErr
			}
			bundle.Warnings = append(bundle.Warnings, secondaryFetchWarning("maven-pom:"+item.Version, "maven pom", pomErr))
			continue
		}
		bundle.POMs = append(bundle.POMs, mavenPOMEntry{
			Version: item.Version,
			POMXML:  string(pomBody),
		})
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode maven live bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(metaURL),
		DocumentType: string(EcosystemMaven),
		ObservedAt:   startedAt,
	}, nil
}

type nugetServiceIndex struct {
	Resources []nugetServiceResource `json:"resources"`
}

type nugetServiceResource struct {
	ID   string `json:"@id"`
	Type string `json:"@type"`
}

type nugetRegistrationIndex struct {
	Items []nugetRegistrationPage `json:"items"`
}

type nugetRegistrationPage struct {
	ID    string                  `json:"@id"`
	Lower string                  `json:"lower"`
	Upper string                  `json:"upper"`
	Count int                     `json:"count"`
	Items []nugetRegistrationLeaf `json:"items"`
}

type nugetRegistrationLeaf struct {
	CatalogEntry nugetV3CatalogEntry `json:"catalogEntry"`
}

func (p HTTPMetadataProvider) fetchNuGetMetadata(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	if len(target.Base.Packages) == 0 {
		return MetadataDocument{}, fmt.Errorf("nuget target requires package name")
	}
	startedAt := time.Now().UTC()
	baseURL := registryBaseURL(target, "https://api.nuget.org/v3/index.json")
	indexURL := baseURL
	if !strings.HasSuffix(strings.ToLower(indexURL), ".json") {
		indexURL = pathJoinURL(baseURL, "v3/index.json")
	}

	svcBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, indexURL, jsonMetadataAcceptHeader, "", nil)
	if err != nil {
		return MetadataDocument{}, err
	}
	var svcIndex nugetServiceIndex
	if err := json.Unmarshal(svcBody, &svcIndex); err != nil {
		return MetadataDocument{}, fmt.Errorf("parse nuget service index: %w", err)
	}
	regBase := findNuGetRegistrationsBase(svcIndex.Resources)
	if regBase == "" {
		return MetadataDocument{}, fmt.Errorf("nuget service index missing RegistrationsBaseUrl")
	}

	pkgName := strings.TrimSpace(target.Base.Packages[0])
	lowerName := strings.ToLower(pkgName)
	regURL := strings.TrimRight(regBase, "/") + "/" + url.PathEscape(lowerName) + "/index.json"
	regBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, regURL, jsonMetadataAcceptHeader, "", nil)
	if err != nil {
		return MetadataDocument{}, err
	}
	var regIndex nugetRegistrationIndex
	if err := json.Unmarshal(regBody, &regIndex); err != nil {
		return MetadataDocument{}, fmt.Errorf("parse nuget registration index: %w", err)
	}

	limit := targetVersionLimit(target)
	bundle := nugetV3Bundle{ID: pkgName}
	collected := make([]nugetV3CatalogEntry, 0, limit)
	for i := len(regIndex.Items) - 1; i >= 0; i-- {
		page := regIndex.Items[i]
		if len(collected) >= limit {
			if len(page.Items) > 0 {
				for _, leaf := range page.Items {
					if v := strings.TrimSpace(leaf.CatalogEntry.Version); v != "" {
						bundle.Stubs = append(bundle.Stubs, v)
					}
				}
			} else if strings.TrimSpace(page.Upper) != "" {
				bundle.Stubs = append(bundle.Stubs, strings.TrimSpace(page.Upper))
			}
			continue
		}
		items := page.Items
		if len(items) == 0 && strings.TrimSpace(page.ID) != "" {
			pageBody, _, _, pageErr := p.doRequest(ctx, target, http.MethodGet, page.ID, jsonMetadataAcceptHeader, "", nil)
			if pageErr != nil {
				if shouldAbortSecondaryFetch(ctx, pageErr) {
					return MetadataDocument{}, pageErr
				}
				bundle.Warnings = append(bundle.Warnings, secondaryFetchWarning(fmt.Sprintf("nuget-page:%d", i), "nuget registration page", pageErr))
				continue
			}
			var subPage nugetRegistrationPage
			if err := json.Unmarshal(pageBody, &subPage); err != nil {
				bundle.Warnings = append(bundle.Warnings, secondaryMalformedWarning(fmt.Sprintf("nuget-page:%d", i), "nuget registration page"))
				continue
			}
			items = subPage.Items
		}
		for _, leaf := range items {
			if strings.TrimSpace(leaf.CatalogEntry.Version) != "" {
				collected = append(collected, leaf.CatalogEntry)
			}
		}
	}
	sort.SliceStable(collected, func(i, j int) bool {
		return compareVersionObservationsDesc(
			PackageVersionObservation{Version: collected[i].Version, PublishedAt: parseTimestamp(collected[i].Published)},
			PackageVersionObservation{Version: collected[j].Version, PublishedAt: parseTimestamp(collected[j].Published)},
		) < 0
	})
	bundle.Entries = collected
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode nuget v3 bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(regURL),
		DocumentType: string(EcosystemNuGet),
		ObservedAt:   startedAt,
	}, nil
}
