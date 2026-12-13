// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ParseRubyGemsPackageMetadata parses a RubyGems API gem JSON or live bundle
// (gem metadata + /api/v1/versions/<name>.json) into package, version,
// dependency, artifact, and source-hint observations.
func ParseRubyGemsPackageMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	if err := validateParserContext(ctx, EcosystemRubyGems, "rubygems gem"); err != nil {
		return ParsedMetadata{}, err
	}
	gemDoc, err := decodeRubyGemsDocument(document)
	if err != nil {
		return ParsedMetadata{}, err
	}
	name := strings.TrimSpace(gemDoc.Gem.Name)
	if name == "" {
		return ParsedMetadata{}, fmt.Errorf("rubygems gem name must not be blank")
	}

	identity := PackageIdentity{Ecosystem: EcosystemRubyGems, Registry: ctx.Registry, RawName: name}
	pkgObs := packageObservation(ctx, identity)
	pkgObs.Licenses = cloneSanitizedStrings(gemDoc.Gem.Licenses)

	latestVersion := strings.TrimSpace(gemDoc.Gem.Version)
	parsed := ParsedMetadata{
		Packages: []PackageObservation{pkgObs},
		Warnings: bundleWarningsToObservations(ctx, &identity, gemDoc.Warnings),
	}

	seenVersions := make(map[string]bool, len(gemDoc.Versions))
	for _, entry := range gemDoc.Versions {
		ver := strings.TrimSpace(entry.Number)
		if ver == "" || seenVersions[ver] {
			continue
		}
		seenVersions[ver] = true
		vo := versionObservation(ctx, identity, ver)
		vo.PublishedAt = parseTimestamp(entry.CreatedAt)
		vo.Yanked = entry.Yanked
		vo.Licenses = cloneSanitizedStrings(firstNonEmptySlice(entry.Licenses, gemDoc.Gem.Licenses))
		if ver == latestVersion && latestVersion != "" {
			vo.Pinned = true
			vo.IsLatestTag = true
		}
		checksums := rubyGemsChecksums(entry.SHA)
		vo.Checksums = checksums
		artifactURL := rubyGemsArtifactURL(ctx.Registry, name, ver)
		if artifactURL != "" {
			vo.ArtifactURLs = []string{artifactURL}
		}
		parsed.Versions = append(parsed.Versions, vo)
		parsed.Artifacts = append(parsed.Artifacts, artifactObservation(
			ctx,
			identity,
			ver,
			name+"-"+ver+".gem",
			"gem",
			artifactURL,
			"",
			0,
			checksums,
		))
	}
	if latestVersion != "" && !seenVersions[latestVersion] {
		vo := versionObservation(ctx, identity, latestVersion)
		vo.Pinned = true
		vo.IsLatestTag = true
		vo.Licenses = cloneSanitizedStrings(pkgObs.Licenses)
		parsed.Versions = append(parsed.Versions, vo)
	}
	sortVersionObservationsDesc(parsed.Versions)

	depVersion := firstNonBlank(latestVersion, firstParsedVersion(parsed.Versions, ""))
	if depVersion != "" {
		parsed.Dependencies = rubyGemsDependencies(ctx, identity, depVersion, gemDoc.Gem.Dependencies)
		parsed.SourceHints = rubyGemsSourceHints(ctx, identity, depVersion, gemDoc.Gem)
	}
	return parsed, nil
}

func decodeRubyGemsDocument(document []byte) (rubyGemsBundle, error) {
	var bundle rubyGemsBundle
	if err := json.Unmarshal(document, &bundle); err != nil {
		return rubyGemsBundle{}, fmt.Errorf("parse rubygems metadata: %w", err)
	}
	if strings.TrimSpace(bundle.Gem.Name) != "" {
		return bundle, nil
	}
	var single rubyGemMetadata
	if err := json.Unmarshal(document, &single); err != nil {
		return rubyGemsBundle{}, fmt.Errorf("parse rubygems gem metadata: %w", err)
	}
	return rubyGemsBundle{Gem: single}, nil
}

type rubyGemsBundle struct {
	Gem      rubyGemMetadata       `json:"gem"`
	Versions []rubyGemVersionEntry `json:"versions"`
	Warnings []catalogWarningEntry `json:"warnings,omitempty"`
}

type rubyGemMetadata struct {
	Name          string              `json:"name"`
	Version       string              `json:"version"`
	Licenses      []string            `json:"licenses"`
	HomepageURI   string              `json:"homepage_uri"`
	SourceCodeURI string              `json:"source_code_uri"`
	Dependencies  rubyGemDependencies `json:"dependencies"`
}

type rubyGemDependencies struct {
	Runtime     []rubyGemDependency `json:"runtime"`
	Development []rubyGemDependency `json:"development"`
}

type rubyGemDependency struct {
	Name         string `json:"name"`
	Requirements string `json:"requirements"`
}

type rubyGemVersionEntry struct {
	Number    string   `json:"number"`
	CreatedAt string   `json:"created_at"`
	Yanked    bool     `json:"yanked"`
	SHA       string   `json:"sha"`
	Licenses  []string `json:"licenses"`
}

func rubyGemsArtifactURL(registry, name, version string) string {
	base := strings.TrimRight(strings.TrimSpace(registry), "/")
	if base == "" {
		return ""
	}
	return sanitizeURL(base + "/downloads/" + name + "-" + version + ".gem")
}

func rubyGemsChecksums(sha256sum string) map[string]string {
	trimmed := strings.TrimSpace(sha256sum)
	if trimmed == "" {
		return nil
	}
	return map[string]string{"sha256": trimmed}
}

func rubyGemsDependencies(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	deps rubyGemDependencies,
) []PackageDependencyObservation {
	out := make([]PackageDependencyObservation, 0, len(deps.Runtime)+len(deps.Development))
	for _, dep := range deps.Runtime {
		if strings.TrimSpace(dep.Name) == "" {
			continue
		}
		out = append(out, dependencyObservation(
			ctx, identity, version,
			PackageIdentity{Ecosystem: EcosystemRubyGems, Registry: ctx.Registry, RawName: dep.Name},
			dep.Requirements, "runtime",
		))
	}
	for _, dep := range deps.Development {
		if strings.TrimSpace(dep.Name) == "" {
			continue
		}
		out = append(out, dependencyObservation(
			ctx, identity, version,
			PackageIdentity{Ecosystem: EcosystemRubyGems, Registry: ctx.Registry, RawName: dep.Name},
			dep.Requirements, "development",
		))
	}
	return out
}

func rubyGemsSourceHints(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	gem rubyGemMetadata,
) []SourceHintObservation {
	var hints []SourceHintObservation
	if strings.TrimSpace(gem.SourceCodeURI) != "" {
		hints = append(hints, sourceHintObservation(ctx, identity, version, "repository", gem.SourceCodeURI, "rubygems-source-code-uri"))
	}
	if strings.TrimSpace(gem.HomepageURI) != "" {
		hints = append(hints, sourceHintObservation(ctx, identity, version, "homepage", gem.HomepageURI, "rubygems-homepage-uri"))
	}
	return hints
}

func firstNonEmptySlice(primary, fallback []string) []string {
	if len(primary) > 0 {
		return primary
	}
	return fallback
}
