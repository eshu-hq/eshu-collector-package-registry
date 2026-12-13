// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (p HTTPMetadataProvider) fetchCargoMetadata(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	if len(target.Base.Packages) == 0 {
		return MetadataDocument{}, fmt.Errorf("cargo target requires crate name")
	}
	startedAt := time.Now().UTC()
	baseURL := registryBaseURL(target, "https://crates.io")
	crateName := strings.TrimSpace(target.Base.Packages[0])
	crateURL := baseURL + "/api/v1/crates/" + url.PathEscape(crateName)

	body, _, _, err := p.doRequest(ctx, target, http.MethodGet, crateURL, jsonMetadataAcceptHeader, "", nil)
	if err != nil {
		return MetadataDocument{}, err
	}
	var doc cargoCrateDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return MetadataDocument{}, fmt.Errorf("parse cargo crate metadata: %w", err)
	}

	candidates := make([]PackageVersionObservation, 0, len(doc.Versions))
	for _, ver := range doc.Versions {
		num := strings.TrimSpace(ver.Num)
		if num == "" {
			continue
		}
		candidates = append(candidates, PackageVersionObservation{
			Version:     num,
			PublishedAt: parseTimestamp(ver.CreatedAt),
			Pinned:      strings.TrimSpace(doc.Crate.MaxVersion) == num && num != "",
			IsLatestTag: strings.TrimSpace(doc.Crate.MaxVersion) == num && num != "",
		})
	}
	selected, _ := rankVersionsForBounding(candidates, targetVersionLimit(target))
	doc.VersionDependencies = make(map[string][]cargoDependencyEntry, len(selected))
	for _, item := range selected {
		depsURL := baseURL + "/api/v1/crates/" + url.PathEscape(crateName) + "/" + url.PathEscape(item.Version) + "/dependencies"
		depBody, _, _, depErr := p.doRequest(ctx, target, http.MethodGet, depsURL, jsonMetadataAcceptHeader, "", nil)
		if depErr != nil {
			continue
		}
		var depResp cargoDependenciesResponse
		if err := json.Unmarshal(depBody, &depResp); err == nil {
			doc.VersionDependencies[item.Version] = depResp.Dependencies
		}
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode cargo crate bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(crateURL),
		DocumentType: string(EcosystemCargo),
		ObservedAt:   startedAt,
	}, nil
}

func (p HTTPMetadataProvider) fetchRubyGemsMetadata(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	if len(target.Base.Packages) == 0 {
		return MetadataDocument{}, fmt.Errorf("rubygems target requires gem name")
	}
	startedAt := time.Now().UTC()
	baseURL := registryBaseURL(target, "https://rubygems.org")
	gemName := strings.TrimSpace(target.Base.Packages[0])
	gemURL := baseURL + "/api/v1/gems/" + url.PathEscape(gemName) + ".json"

	gemBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, gemURL, jsonMetadataAcceptHeader, "", nil)
	if err != nil {
		return MetadataDocument{}, err
	}
	var gemMeta rubyGemMetadata
	if err := json.Unmarshal(gemBody, &gemMeta); err != nil {
		return MetadataDocument{}, fmt.Errorf("parse rubygems gem metadata: %w", err)
	}

	versionsURL := baseURL + "/api/v1/versions/" + url.PathEscape(gemName) + ".json"
	var versions []rubyGemVersionEntry
	if verBody, _, _, vErr := p.doRequest(ctx, target, http.MethodGet, versionsURL, jsonMetadataAcceptHeader, "", nil); vErr == nil {
		if err := json.Unmarshal(verBody, &versions); err != nil {
			versions = nil
		}
	}
	encoded, err := json.Marshal(rubyGemsBundle{
		Gem:      gemMeta,
		Versions: versions,
	})
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode rubygems bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(gemURL),
		DocumentType: string(EcosystemRubyGems),
		ObservedAt:   startedAt,
	}, nil
}

func (p HTTPMetadataProvider) fetchNativeWithoutMetadataURL(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	switch target.Base.Ecosystem {
	case EcosystemGoModule:
		return p.fetchGoProxyMetadata(ctx, target)
	case EcosystemMaven:
		return p.fetchMavenMetadata(ctx, target)
	case EcosystemNuGet:
		return p.fetchNuGetMetadata(ctx, target)
	case EcosystemCargo:
		return p.fetchCargoMetadata(ctx, target)
	case EcosystemRubyGems:
		return p.fetchRubyGemsMetadata(ctx, target)
	case EcosystemNPM:
		if len(target.Base.Packages) == 0 {
			return MetadataDocument{}, fmt.Errorf("npm target requires package name or metadata_url")
		}
		baseURL := registryBaseURL(target, "https://registry.npmjs.org")
		cloned := target
		cloned.MetadataURL = baseURL + "/" + url.PathEscape(strings.TrimSpace(target.Base.Packages[0]))
		return p.fetchExplicitMetadataURL(ctx, cloned)
	case EcosystemPyPI:
		if len(target.Base.Packages) == 0 {
			return MetadataDocument{}, fmt.Errorf("pypi target requires package name or metadata_url")
		}
		baseURL := registryBaseURL(target, "https://pypi.org/pypi")
		cloned := target
		cloned.MetadataURL = baseURL + "/" + url.PathEscape(strings.TrimSpace(target.Base.Packages[0])) + "/json"
		return p.fetchExplicitMetadataURL(ctx, cloned)
	default:
		return MetadataDocument{}, fmt.Errorf("metadata_url is required")
	}
}
