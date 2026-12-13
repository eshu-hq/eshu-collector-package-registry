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

const githubPackagesMaxPages = 10

// Truncation causes reported in pagination warnings.
var githubPageCapCause = fmt.Sprintf("reached %d-page pagination cap", githubPackagesMaxPages)

const githubRefusedLinkCause = `refused an unsafe or unparseable rel="next" link`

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

	packages, truncatedPackages, packageListCause, err := p.fetchGitHubPackageList(ctx, target, firstURL, pkgLimit)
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
	} else if packageListCause != "" {
		bundle.Warnings = append(bundle.Warnings, catalogWarningEntry{
			WarningKey:  "package-limit:" + owner,
			WarningCode: "package_limit_truncated",
			Severity:    "warning",
			Message:     fmt.Sprintf("github_packages catalog for %s %s; kept %d packages, additional packages may exist", owner, packageListCause, len(packages)),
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
		versions, versionsCause, secondaryWarn, err := p.fetchGitHubPackageVersions(ctx, target, pkgName, versURL, verLimit)
		if err != nil {
			return MetadataDocument{}, err
		}
		entry.Versions = versions
		if secondaryWarn != nil {
			bundle.Warnings = append(bundle.Warnings, *secondaryWarn)
		} else if versionsCause != "" {
			bundle.Warnings = append(bundle.Warnings, catalogWarningEntry{
				WarningKey:  "version-limit:" + entry.Name,
				WarningCode: "version_limit_truncated",
				Severity:    "warning",
				Message:     fmt.Sprintf("github_packages versions for %s %s; kept %d versions, additional versions may exist", entry.Name, versionsCause, len(entry.Versions)),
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

func (p HTTPMetadataProvider) fetchGitHubPackageVersions(
	ctx context.Context,
	target FetchTarget,
	pkgName string,
	nextURL string,
	verLimit int,
) ([]catalogVersionEntry, string, *catalogWarningEntry, error) {
	refused := false
	versions := make([]catalogVersionEntry, 0, min(verLimit+1, 100))
	for pageNum := 0; pageNum < githubPackagesMaxPages && nextURL != ""; pageNum++ {
		verBody, _, headers, err := p.doRequest(ctx, target, http.MethodGet, nextURL, jsonMetadataAcceptHeader, "", nil)
		if err != nil {
			if shouldAbortSecondaryFetch(ctx, err) {
				return nil, "", nil, err
			}
			w := secondaryFetchWarning("github-versions:"+pkgName, "github packages versions", err)
			return versions, "", &w, nil
		}
		var rawVersions []githubPackageVersion
		if err := json.Unmarshal(verBody, &rawVersions); err != nil {
			w := secondaryMalformedWarning("github-versions:"+pkgName, "github packages versions")
			return versions, "", &w, nil
		}
		for _, rv := range rawVersions {
			if strings.TrimSpace(rv.Name) == "" {
				continue
			}
			versions = append(versions, catalogVersionEntry{
				Version:     strings.TrimSpace(rv.Name),
				PublishedAt: firstNonBlank(rv.CreatedAt, rv.UpdatedAt),
			})
		}
		nextURL, refused = parseGitHubNextLink(nextURL, headers.Get("Link"))
		if len(versions) > verLimit {
			break
		}
	}
	// Above verLimit the bounding step emits its own truncation warning.
	if len(versions) > verLimit {
		return versions, "", nil, nil
	}
	return versions, githubTruncationCause(nextURL, refused), nil, nil
}

func (p HTTPMetadataProvider) fetchGitHubPackageList(
	ctx context.Context,
	target FetchTarget,
	nextURL string,
	pkgLimit int,
) ([]githubPackageSummary, int, string, error) {
	refused := false
	collected := make([]githubPackageSummary, 0, min(pkgLimit, 100))
	totalObserved := 0
	for pageNum := 0; pageNum < githubPackagesMaxPages && nextURL != ""; pageNum++ {
		body, _, headers, err := p.doRequest(ctx, target, http.MethodGet, nextURL, jsonMetadataAcceptHeader, "", nil)
		if err != nil {
			return nil, 0, "", err
		}
		var page []githubPackageSummary
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, 0, "", fmt.Errorf("parse github packages list: %w", err)
		}
		for _, item := range page {
			totalObserved++
			if len(collected) < pkgLimit {
				collected = append(collected, item)
			}
		}
		nextURL, refused = parseGitHubNextLink(nextURL, headers.Get("Link"))
		if len(collected) >= pkgLimit {
			if nextURL != "" {
				totalObserved++
			}
			break
		}
	}
	// Above pkgLimit the caller reports the package_limit truncation instead.
	if totalObserved > pkgLimit {
		return collected, totalObserved, "", nil
	}
	return collected, totalObserved, githubTruncationCause(nextURL, refused), nil
}

// githubTruncationCause explains why pagination stopped with data left
// unread, or returns "" when the listing was read to the end.
func githubTruncationCause(nextURL string, refused bool) string {
	switch {
	case refused:
		return githubRefusedLinkCause
	case nextURL != "":
		return githubPageCapCause
	default:
		return ""
	}
}

// parseGitHubNextLink returns the rel="next" URL from a Link header when it is
// on the same host as currentURL and keeps the scheme or upgrades http to
// https. rejected reports that a rel="next" link exists but cannot be
// followed, so the caller must treat its listing as truncated.
func parseGitHubNextLink(currentURL, linkHeader string) (nextURL string, rejected bool) {
	currParsed, currErr := url.Parse(currentURL)
	for _, part := range strings.Split(linkHeader, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		rejected = true
		start := strings.IndexByte(part, '<')
		end := strings.IndexByte(part, '>')
		if currErr != nil || start < 0 || end <= start+1 {
			continue
		}
		candidate := strings.TrimSpace(part[start+1 : end])
		candParsed, err := url.Parse(candidate)
		if err != nil || candParsed.Host == "" || !strings.EqualFold(candParsed.Host, currParsed.Host) {
			continue
		}
		upgrade := strings.EqualFold(currParsed.Scheme, "http") && strings.EqualFold(candParsed.Scheme, "https")
		if !upgrade && !strings.EqualFold(candParsed.Scheme, currParsed.Scheme) {
			continue
		}
		return candidate, false
	}
	return "", rejected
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
