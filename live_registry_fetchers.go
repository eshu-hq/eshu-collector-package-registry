// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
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
			if shouldAbortSecondaryFetch(ctx, depErr) {
				return MetadataDocument{}, depErr
			}
			doc.Warnings = append(doc.Warnings, secondaryFetchWarning("cargo-deps:"+item.Version, "cargo version dependencies", depErr))
			continue
		}
		var depResp cargoDependenciesResponse
		if err := json.Unmarshal(depBody, &depResp); err != nil {
			doc.Warnings = append(doc.Warnings, secondaryMalformedWarning("cargo-deps:"+item.Version, "cargo version dependencies"))
			continue
		}
		doc.VersionDependencies[item.Version] = depResp.Dependencies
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
	var warnings []catalogWarningEntry
	verBody, _, _, vErr := p.doRequest(ctx, target, http.MethodGet, versionsURL, jsonMetadataAcceptHeader, "", nil)
	if vErr != nil {
		if shouldAbortSecondaryFetch(ctx, vErr) {
			return MetadataDocument{}, vErr
		}
		warnings = append(warnings, secondaryFetchWarning("rubygems-versions:"+gemName, "rubygems versions list", vErr))
	} else if err := json.Unmarshal(verBody, &versions); err != nil {
		versions = nil
		warnings = append(warnings, secondaryMalformedWarning("rubygems-versions:"+gemName, "rubygems versions list"))
	}
	encoded, err := json.Marshal(rubyGemsBundle{
		Gem:      gemMeta,
		Versions: versions,
		Warnings: warnings,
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
	if len(target.Base.Packages) > 1 {
		return MetadataDocument{}, configErrorf("native single-package target accepts at most one entry in packages")
	}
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

func registryBaseURL(target FetchTarget, fallback string) string {
	trimmed := strings.TrimRight(firstNonBlank(target.RegistryURL, target.Base.Registry), "/")
	if trimmed == "" {
		return fallback
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	return "https://" + trimmed
}

func targetVersionLimit(target FetchTarget) int {
	if target.Base.VersionLimit > 0 {
		return target.Base.VersionLimit
	}
	return defaultVersionLimit
}

func targetPackageLimit(target FetchTarget) int {
	if target.Base.PackageLimit > 0 {
		return target.Base.PackageLimit
	}
	return defaultPackageLimit
}

func escapeGoModulePath(module string) string {
	var b strings.Builder
	b.Grow(len(module))
	for i := 0; i < len(module); i++ {
		c := module[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c + ('a' - 'A'))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func findNuGetRegistrationsBase(resources []nugetServiceResource) string {
	for _, preferred := range []string{
		"RegistrationsBaseUrl/3.6.0",
		"RegistrationsBaseUrl/3.4.0",
		"RegistrationsBaseUrl/3.0.0",
		"RegistrationsBaseUrl",
	} {
		for _, res := range resources {
			if res.Type == preferred && strings.TrimSpace(res.ID) != "" {
				return strings.TrimSpace(res.ID)
			}
		}
	}
	for _, res := range resources {
		if strings.HasPrefix(res.Type, "RegistrationsBaseUrl") && strings.TrimSpace(res.ID) != "" {
			return strings.TrimSpace(res.ID)
		}
	}
	return ""
}

func pathJoinURL(baseURL, suffix string) string {
	parsed, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(suffix, "/")
	}
	parsed.Path = path.Join(parsed.Path, suffix)
	return parsed.String()
}

func configuredCredentialBaseURL(target FetchTarget) string {
	switch target.DiscoveryMode {
	case DiscoveryModeGitHubPackages:
		return firstNonBlank(strings.TrimRight(target.APIURL, "/"), "https://api.github.com")
	case DiscoveryModeArtifactoryAQL, DiscoveryModeArtifactoryStorage:
		return artifactoryAPIBase(target)
	case DiscoveryModeCatalog:
		switch strings.ToLower(strings.TrimSpace(target.Base.Provider)) {
		case "github_packages", "github":
			return firstNonBlank(strings.TrimRight(target.APIURL, "/"), "https://api.github.com")
		case "jfrog", "artifactory":
			return artifactoryAPIBase(target)
		}
	}
	if strings.TrimSpace(target.MetadataURL) != "" {
		return strings.TrimSpace(target.MetadataURL)
	}
	if strings.TrimSpace(target.APIURL) != "" {
		return strings.TrimSpace(target.APIURL)
	}
	return registryBaseURL(target, defaultRegistryBaseURL(target.Base.Ecosystem))
}

func defaultRegistryBaseURL(ecosystem Ecosystem) string {
	switch ecosystem {
	case EcosystemGoModule:
		return "https://proxy.golang.org"
	case EcosystemMaven:
		return "https://repo.maven.apache.org/maven2"
	case EcosystemNuGet:
		return "https://api.nuget.org/v3/index.json"
	case EcosystemCargo:
		return "https://crates.io"
	case EcosystemRubyGems:
		return "https://rubygems.org"
	case EcosystemNPM:
		return "https://registry.npmjs.org"
	case EcosystemPyPI:
		return "https://pypi.org/pypi"
	default:
		return ""
	}
}

func shouldAttachCredentials(target FetchTarget, reqURL *url.URL) bool {
	if reqURL == nil || strings.TrimSpace(reqURL.Host) == "" {
		return false
	}
	baseRaw := strings.TrimSpace(configuredCredentialBaseURL(target))
	if baseRaw == "" {
		return false
	}
	baseURL, err := url.Parse(baseRaw)
	if err != nil || strings.TrimSpace(baseURL.Host) == "" {
		return false
	}
	if !strings.EqualFold(reqURL.Host, baseURL.Host) {
		return false
	}
	if strings.EqualFold(baseURL.Scheme, "https") && !strings.EqualFold(reqURL.Scheme, "https") {
		return false
	}
	return true
}

func shouldAbortSecondaryFetch(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errRedirectSchemeDowngrade) {
		return true
	}
	var rf RegistryFailure
	if errors.As(err, &rf) {
		switch rf.Class {
		case RegistryFailureAuthDenied,
			RegistryFailureRateLimited,
			RegistryFailureRetryable,
			RegistryFailureCanceled:
			return true
		default:
			return false
		}
	}
	return !isMetadataTooLarge(err)
}

func secondaryFetchWarning(warningKey, subject string, err error) catalogWarningEntry {
	detail := "non-retryable error"
	var rf RegistryFailure
	if errors.As(err, &rf) && rf.StatusCode > 0 {
		detail = fmt.Sprintf("HTTP %d", rf.StatusCode)
	} else if isMetadataTooLarge(err) {
		detail = "metadata_too_large"
	}
	return catalogWarningEntry{
		WarningKey:  warningKey,
		WarningCode: warningCodeSecondaryFetchFailed,
		Severity:    "warning",
		Message:     fmt.Sprintf("secondary fetch for %s failed (%s); metadata may be incomplete", subject, detail),
	}
}

func secondaryMalformedWarning(warningKey, subject string) catalogWarningEntry {
	return catalogWarningEntry{
		WarningKey:  warningKey,
		WarningCode: warningCodeMalformedMetadata,
		Severity:    "warning",
		Message:     fmt.Sprintf("secondary metadata for %s was malformed; metadata may be incomplete", subject),
	}
}

func bundleWarningsToObservations(
	ctx MetadataParserContext,
	pkg *PackageIdentity,
	warnings []catalogWarningEntry,
) []WarningObservation {
	if len(warnings) == 0 {
		return nil
	}
	out := make([]WarningObservation, 0, len(warnings))
	for _, w := range warnings {
		key := strings.TrimSpace(w.WarningKey)
		code := strings.TrimSpace(w.WarningCode)
		if key == "" || code == "" {
			continue
		}
		var pkgCopy *PackageIdentity
		if pkg != nil {
			copied := *pkg
			pkgCopy = &copied
		}
		out = append(out, WarningObservation{
			WarningKey:          key,
			WarningCode:         code,
			Severity:            firstNonBlank(w.Severity, "warning"),
			Message:             sanitizeText(w.Message),
			Ecosystem:           ctx.Ecosystem,
			Package:             pkgCopy,
			ScopeID:             ctx.ScopeID,
			GenerationID:        ctx.GenerationID,
			CollectorInstanceID: ctx.CollectorInstanceID,
			FencingToken:        ctx.FencingToken,
			ObservedAt:          ctx.ObservedAt,
			SourceURI:           ctx.SourceURI,
		})
	}
	return out
}
