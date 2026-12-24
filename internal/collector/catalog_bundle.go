// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"strings"
)

const documentTypeCatalog = "catalog_bundle"

type catalogBundle struct {
	Hosting  []catalogHostingEntry `json:"hosting,omitempty"`
	Packages []catalogPackageEntry `json:"packages,omitempty"`
	Warnings []catalogWarningEntry `json:"warnings,omitempty"`
}

type catalogHostingEntry struct {
	Provider       string `json:"provider"`
	Repository     string `json:"repository"`
	RepositoryType string `json:"repository_type,omitempty"`
	Ecosystem      string `json:"ecosystem,omitempty"`
	UpstreamID     string `json:"upstream_id,omitempty"`
	UpstreamURL    string `json:"upstream_url,omitempty"`
}

type catalogPackageEntry struct {
	Name       string                `json:"name"`
	Namespace  string                `json:"namespace,omitempty"`
	Ecosystem  string                `json:"ecosystem,omitempty"`
	Visibility string                `json:"visibility,omitempty"`
	Versions   []catalogVersionEntry `json:"versions,omitempty"`
}

type catalogVersionEntry struct {
	Version     string            `json:"version"`
	PublishedAt string            `json:"published_at,omitempty"`
	Artifacts   []genericArtifact `json:"artifacts,omitempty"`
}

type catalogWarningEntry struct {
	WarningKey  string `json:"warning_key"`
	WarningCode string `json:"warning_code"`
	Severity    string `json:"severity,omitempty"`
	Message     string `json:"message,omitempty"`
}

// ParseCatalogBundleMetadata decodes a provider catalog discovery bundle
// (Artifactory AQL/storage or GitHub Packages) into normalized collector
// observations.
func ParseCatalogBundleMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	var bundle catalogBundle
	if err := json.Unmarshal(document, &bundle); err != nil {
		return ParsedMetadata{}, fmt.Errorf("parse catalog bundle metadata: %w", err)
	}
	parsed := ParsedMetadata{}
	for _, h := range bundle.Hosting {
		if strings.TrimSpace(h.Provider) == "" || strings.TrimSpace(h.Repository) == "" {
			continue
		}
		eco := ctx.Ecosystem
		if normalized := NormalizeEcosystem(Ecosystem(h.Ecosystem)); normalized != "" {
			eco = normalized
		}
		parsed.Hosting = append(parsed.Hosting, RepositoryHostingObservation{
			Provider:            strings.TrimSpace(h.Provider),
			Registry:            ctx.Registry,
			Repository:          strings.TrimSpace(h.Repository),
			RepositoryType:      strings.TrimSpace(h.RepositoryType),
			Ecosystem:           eco,
			UpstreamID:          strings.TrimSpace(h.UpstreamID),
			UpstreamURL:         sanitizeURL(h.UpstreamURL),
			ScopeID:             ctx.ScopeID,
			GenerationID:        ctx.GenerationID,
			CollectorInstanceID: ctx.CollectorInstanceID,
			FencingToken:        ctx.FencingToken,
			ObservedAt:          ctx.ObservedAt,
			SourceURI:           ctx.SourceURI,
		})
	}
	for _, pkg := range bundle.Packages {
		name := strings.TrimSpace(pkg.Name)
		if name == "" {
			continue
		}
		eco := ctx.Ecosystem
		if normalized := NormalizeEcosystem(Ecosystem(pkg.Ecosystem)); normalized != "" {
			eco = normalized
		}
		identity := PackageIdentity{
			Ecosystem: eco,
			Registry:  ctx.Registry,
			RawName:   name,
			Namespace: strings.TrimSpace(pkg.Namespace),
		}
		vis := ctx.Visibility
		if parsedVis := parseVisibility(pkg.Visibility); parsedVis != VisibilityUnknown {
			vis = parsedVis
		}
		parsed.Packages = append(parsed.Packages, packageObservationWithVisibility(ctx, identity, vis))
		pkgVersions := make([]PackageVersionObservation, 0, len(pkg.Versions))
		for _, ver := range pkg.Versions {
			v := strings.TrimSpace(ver.Version)
			if v == "" {
				continue
			}
			vo := versionObservation(ctx, identity, v)
			vo.PublishedAt = parseTimestamp(ver.PublishedAt)
			for _, art := range ver.Artifacts {
				key := firstNonBlank(art.Key, art.Path, artifactKey(art.URL))
				if key == "" {
					continue
				}
				artURL := sanitizeURL(art.URL)
				if artURL != "" {
					vo.ArtifactURLs = appendUniqueString(vo.ArtifactURLs, artURL)
				}
				parsed.Artifacts = append(parsed.Artifacts, artifactObservation(
					ctx,
					identity,
					v,
					key,
					firstNonBlank(art.Type, "artifact"),
					art.URL,
					firstNonBlank(art.Path, key),
					art.Size,
					art.hashes(),
				))
			}
			pkgVersions = append(pkgVersions, vo)
		}
		sortVersionObservationsDesc(pkgVersions)
		parsed.Versions = append(parsed.Versions, pkgVersions...)
	}
	for _, w := range bundle.Warnings {
		if strings.TrimSpace(w.WarningKey) == "" || strings.TrimSpace(w.WarningCode) == "" {
			continue
		}
		parsed.Warnings = append(parsed.Warnings, WarningObservation{
			WarningKey:          strings.TrimSpace(w.WarningKey),
			WarningCode:         strings.TrimSpace(w.WarningCode),
			Severity:            firstNonBlank(w.Severity, "warning"),
			Message:             sanitizeText(w.Message),
			Ecosystem:           ctx.Ecosystem,
			ScopeID:             ctx.ScopeID,
			GenerationID:        ctx.GenerationID,
			CollectorInstanceID: ctx.CollectorInstanceID,
			FencingToken:        ctx.FencingToken,
			ObservedAt:          ctx.ObservedAt,
			SourceURI:           ctx.SourceURI,
		})
	}
	return parsed, nil
}
