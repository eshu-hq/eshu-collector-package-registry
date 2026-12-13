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

type githubPackageSummary struct {
	Name        string `json:"name"`
	PackageType string `json:"package_type"`
	Visibility  string `json:"visibility"`
	HTMLURL     string `json:"html_url"`
}

type githubPackageVersion struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func (p HTTPMetadataProvider) fetchGitHubPackagesCatalog(ctx context.Context, target FetchTarget) (MetadataDocument, error) {
	owner := strings.TrimSpace(target.Base.Namespace)
	if owner == "" {
		return MetadataDocument{}, fmt.Errorf("github_packages catalog discovery requires owner namespace")
	}
	startedAt := time.Now().UTC()
	apiBase := firstNonBlank(strings.TrimRight(target.APIURL, "/"), "https://api.github.com")
	ownerSegment := "orgs"
	if target.OwnerType == "user" {
		ownerSegment = "users"
	}

	pkgLimit := targetPackageLimit(target)
	verLimit := targetVersionLimit(target)
	packageType := githubPackagesType(target.Base.Ecosystem)
	if packageType == "" {
		return MetadataDocument{}, configErrorf("github_packages discovery does not support configured ecosystem")
	}

	firstURL := apiBase + "/" + ownerSegment + "/" + url.PathEscape(owner) + "/packages?per_page=100&package_type=" + url.QueryEscape(packageType)

	packages, truncatedPackages, err := p.fetchGitHubPackageList(ctx, target, firstURL, pkgLimit)
	if err != nil {
		return MetadataDocument{}, err
	}

	hosting := catalogHostingEntry{
		Provider:   firstNonBlank(target.Base.Provider, "github_packages"),
		Repository: owner,
		Ecosystem:  string(target.Base.Ecosystem),
	}
	bundle := catalogBundle{
		Hosting: []catalogHostingEntry{hosting},
	}
	if truncatedPackages > pkgLimit {
		bundle.Warnings = append(bundle.Warnings, catalogWarningEntry{
			WarningKey:  "package-limit:" + owner,
			WarningCode: "package_limit_truncated",
			Severity:    "warning",
			Message:     fmt.Sprintf("github_packages catalog discovered %d+ packages; kept %d due to package_limit %d", truncatedPackages, pkgLimit, pkgLimit),
		})
	}

	for _, pkg := range packages {
		pkgName := strings.TrimSpace(pkg.Name)
		if pkgName == "" {
			continue
		}
		effType := firstNonBlank(pkg.PackageType, packageType, "npm")
		effEco := githubPackageEcosystem(effType, target.Base.Ecosystem)
		entry := catalogPackageEntry{
			Name:       githubPackageName(effEco, owner, pkgName),
			Namespace:  githubPackageNamespace(effEco, owner),
			Ecosystem:  string(effEco),
			Visibility: pkg.Visibility,
		}
		versURL := apiBase + "/" + ownerSegment + "/" + url.PathEscape(owner) +
			"/packages/" + url.PathEscape(effType) + "/" + url.PathEscape(pkgName) +
			fmt.Sprintf("/versions?per_page=%d", min(100, verLimit+1))
		verBody, _, _, err := p.doRequest(ctx, target, http.MethodGet, versURL, jsonMetadataAcceptHeader, "", nil)
		if err != nil {
			if shouldAbortSecondaryFetch(ctx, err) {
				return MetadataDocument{}, err
			}
			bundle.Warnings = append(bundle.Warnings, secondaryFetchWarning("github-versions:"+pkgName, "github packages versions", err))
			bundle.Packages = append(bundle.Packages, entry)
			continue
		}
		var rawVersions []githubPackageVersion
		if err := json.Unmarshal(verBody, &rawVersions); err != nil {
			bundle.Warnings = append(bundle.Warnings, secondaryMalformedWarning("github-versions:"+pkgName, "github packages versions"))
			bundle.Packages = append(bundle.Packages, entry)
			continue
		}
		for _, rv := range rawVersions {
			if strings.TrimSpace(rv.Name) == "" {
				continue
			}
			entry.Versions = append(entry.Versions, catalogVersionEntry{
				Version:     strings.TrimSpace(rv.Name),
				PublishedAt: firstNonBlank(rv.CreatedAt, rv.UpdatedAt),
			})
		}
		bundle.Packages = append(bundle.Packages, entry)
	}

	encoded, err := json.Marshal(bundle)
	if err != nil {
		return MetadataDocument{}, fmt.Errorf("encode github packages catalog bundle: %w", err)
	}
	return MetadataDocument{
		Body:         encoded,
		SourceURI:    safeSourceURI(firstURL),
		DocumentType: documentTypeCatalog,
		ObservedAt:   startedAt,
	}, nil
}

func (p HTTPMetadataProvider) fetchGitHubPackageList(
	ctx context.Context,
	target FetchTarget,
	nextURL string,
	pkgLimit int,
) ([]githubPackageSummary, int, error) {
	collected := make([]githubPackageSummary, 0, pkgLimit)
	totalObserved := 0
	const maxPages = 10
	for pageNum := 0; pageNum < maxPages && nextURL != ""; pageNum++ {
		body, _, headers, err := p.doRequest(ctx, target, http.MethodGet, nextURL, jsonMetadataAcceptHeader, "", nil)
		if err != nil {
			return nil, 0, err
		}
		var page []githubPackageSummary
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, 0, fmt.Errorf("parse github packages list: %w", err)
		}
		for _, item := range page {
			totalObserved++
			if len(collected) < pkgLimit {
				collected = append(collected, item)
			}
		}
		nextLink := parseGitHubNextLink(headers.Get("Link"), nextURL)
		if len(collected) >= pkgLimit {
			if nextLink != "" {
				totalObserved++
			}
			break
		}
		nextURL = nextLink
	}
	return collected, totalObserved, nil
}

func parseGitHubNextLink(linkHeader, currentURL string) string {
	if strings.TrimSpace(linkHeader) == "" {
		return ""
	}
	currParsed, err := url.Parse(currentURL)
	if err != nil {
		return ""
	}
	for _, part := range strings.Split(linkHeader, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start := strings.IndexByte(part, '<')
		end := strings.IndexByte(part, '>')
		if start < 0 || end <= start+1 {
			continue
		}
		candidate := strings.TrimSpace(part[start+1 : end])
		candParsed, err := url.Parse(candidate)
		if err != nil || candParsed.Host != currParsed.Host {
			continue
		}
		return candidate
	}
	return ""
}

func githubPackagesType(eco Ecosystem) string {
	switch eco {
	case EcosystemNPM:
		return "npm"
	case EcosystemMaven:
		return "maven"
	case EcosystemNuGet:
		return "nuget"
	case EcosystemRubyGems:
		return "rubygems"
	default:
		return ""
	}
}

func githubPackageEcosystem(pkgType string, fallback Ecosystem) Ecosystem {
	if eco := NormalizeEcosystem(Ecosystem(pkgType)); eco != "" {
		return eco
	}
	return fallback
}

func githubPackageName(eco Ecosystem, owner, pkgName string) string {
	trimmedName := strings.TrimSpace(pkgName)
	trimmedOwner := strings.TrimSpace(owner)
	if eco == EcosystemNPM && trimmedName != "" && trimmedOwner != "" && !strings.HasPrefix(trimmedName, "@") {
		return "@" + trimmedOwner + "/" + trimmedName
	}
	return trimmedName
}

func githubPackageNamespace(eco Ecosystem, owner string) string {
	if eco == EcosystemNPM {
		return ""
	}
	return owner
}
