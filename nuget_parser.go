// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
)

// ParseNuGetPackageMetadata parses one NuGet nuspec XML fixture or V3
// registration JSON bundle into reported package, version, dependency,
// artifact, and source-hint observations.
func ParseNuGetPackageMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	if err := validateParserContext(ctx, EcosystemNuGet, "nuget package"); err != nil {
		return ParsedMetadata{}, err
	}
	if trimmed := bytes.TrimSpace(document); len(trimmed) > 0 && trimmed[0] == '{' {
		return parseNuGetBundleMetadata(ctx, trimmed)
	}
	var pkg nugetPackage
	if err := xml.Unmarshal(document, &pkg); err != nil {
		return ParsedMetadata{}, fmt.Errorf("parse nuget package metadata: %w", err)
	}
	name := strings.TrimSpace(pkg.Metadata.ID)
	version := strings.TrimSpace(pkg.Metadata.Version)
	if name == "" {
		return ParsedMetadata{}, fmt.Errorf("nuget package id must not be blank")
	}

	identity := PackageIdentity{Ecosystem: EcosystemNuGet, Registry: ctx.Registry, RawName: name}
	parsed := ParsedMetadata{
		Packages: []PackageObservation{packageObservation(ctx, identity)},
	}
	if version != "" {
		artifactKey := strings.ToLower(name) + "." + strings.ToLower(version) + ".nupkg"
		versionObservation := versionObservation(ctx, identity, version)
		parsed.Versions = append(parsed.Versions, versionObservation)
		parsed.Artifacts = append(parsed.Artifacts, artifactObservation(
			ctx,
			identity,
			version,
			artifactKey,
			"nupkg",
			"",
			artifactKey,
			0,
			nil,
		))
	}
	parsed.Dependencies = nugetDependencies(ctx, identity, version, pkg.Metadata.Dependencies)
	parsed.SourceHints = nugetSourceHints(ctx, identity, version, pkg.Metadata)
	return parsed, nil
}

type nugetV3Bundle struct {
	ID       string                `json:"id"`
	Entries  []nugetV3CatalogEntry `json:"entries"`
	Stubs    []string              `json:"stub_versions,omitempty"`
	Warnings []catalogWarningEntry `json:"warnings,omitempty"`
}

type nugetV3CatalogEntry struct {
	ID                string                   `json:"id"`
	Version           string                   `json:"version"`
	Listed            *bool                    `json:"listed"`
	Published         string                   `json:"published"`
	LicenseExpression string                   `json:"licenseExpression"`
	ProjectURL        string                   `json:"projectUrl"`
	PackageContent    string                   `json:"packageContent"`
	Deprecation       json.RawMessage          `json:"deprecation"`
	DependencyGroups  []nugetV3DependencyGroup `json:"dependencyGroups"`
}

type nugetV3DependencyGroup struct {
	TargetFramework string              `json:"targetFramework"`
	Dependencies    []nugetV3Dependency `json:"dependencies"`
}

type nugetV3Dependency struct {
	ID    string `json:"id"`
	Range string `json:"range"`
}

func parseNuGetBundleMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	var bundle nugetV3Bundle
	if err := json.Unmarshal(document, &bundle); err != nil {
		return ParsedMetadata{}, fmt.Errorf("parse nuget v3 bundle: %w", err)
	}
	name := strings.TrimSpace(bundle.ID)
	if name == "" && len(bundle.Entries) > 0 {
		name = strings.TrimSpace(bundle.Entries[0].ID)
	}
	if name == "" {
		return ParsedMetadata{}, fmt.Errorf("nuget package id must not be blank")
	}

	identity := PackageIdentity{Ecosystem: EcosystemNuGet, Registry: ctx.Registry, RawName: name}
	pkgObs := packageObservation(ctx, identity)
	parsed := ParsedMetadata{
		Warnings: bundleWarningsToObservations(ctx, &identity, bundle.Warnings),
	}
	seen := map[string]bool{}
	for _, entry := range bundle.Entries {
		ver := strings.TrimSpace(entry.Version)
		if ver == "" || seen[ver] {
			continue
		}
		seen[ver] = true
		vo := versionObservation(ctx, identity, ver)
		vo.PublishedAt = parseTimestamp(entry.Published)
		if entry.Listed != nil && !*entry.Listed {
			vo.Unlisted = true
		}
		if trimmedDep := bytes.TrimSpace(entry.Deprecation); len(trimmedDep) > 0 && !bytes.Equal(trimmedDep, []byte("null")) {
			vo.Deprecated = true
		}
		if lic := strings.TrimSpace(entry.LicenseExpression); lic != "" {
			vo.Licenses = []string{lic}
			if len(pkgObs.Licenses) == 0 {
				pkgObs.Licenses = []string{lic}
			}
		}
		artifactURL := sanitizeURL(entry.PackageContent)
		if artifactURL != "" {
			vo.ArtifactURLs = []string{artifactURL}
		}
		artifactKey := strings.ToLower(name) + "." + strings.ToLower(ver) + ".nupkg"
		parsed.Versions = append(parsed.Versions, vo)
		parsed.Artifacts = append(parsed.Artifacts, artifactObservation(
			ctx, identity, ver, artifactKey, "nupkg", artifactURL, artifactKey, 0, nil,
		))
		for _, group := range entry.DependencyGroups {
			for _, dep := range group.Dependencies {
				depName := strings.TrimSpace(dep.ID)
				if depName == "" {
					continue
				}
				depObs := dependencyObservation(
					ctx, identity, ver,
					PackageIdentity{Ecosystem: EcosystemNuGet, Registry: ctx.Registry, RawName: depName},
					dep.Range, "runtime",
				)
				depObs.TargetFramework = strings.TrimSpace(group.TargetFramework)
				parsed.Dependencies = append(parsed.Dependencies, depObs)
			}
		}
		if strings.TrimSpace(entry.ProjectURL) != "" {
			parsed.SourceHints = append(parsed.SourceHints, sourceHintObservation(
				ctx, identity, ver, "homepage", entry.ProjectURL, "nuget-project-url-field",
			))
		}
	}
	for _, stubVer := range bundle.Stubs {
		ver := strings.TrimSpace(stubVer)
		if ver == "" || seen[ver] {
			continue
		}
		seen[ver] = true
		parsed.Versions = append(parsed.Versions, versionObservation(ctx, identity, ver))
	}
	sortVersionObservationsDesc(parsed.Versions)
	parsed.Packages = []PackageObservation{pkgObs}
	return parsed, nil
}

type nugetPackage struct {
	Metadata nugetMetadata `xml:"metadata"`
}

type nugetMetadata struct {
	ID           string               `xml:"id"`
	Version      string               `xml:"version"`
	ProjectURL   string               `xml:"projectUrl"`
	Repository   nugetRepository      `xml:"repository"`
	Dependencies nugetDependenciesXML `xml:"dependencies"`
}

type nugetRepository struct {
	URL  string `xml:"url,attr"`
	Type string `xml:"type,attr"`
}

type nugetDependenciesXML struct {
	Direct []nugetDependency      `xml:"dependency"`
	Groups []nugetDependencyGroup `xml:"group"`
}

type nugetDependencyGroup struct {
	TargetFramework string            `xml:"targetFramework,attr"`
	Dependencies    []nugetDependency `xml:"dependency"`
}

type nugetDependency struct {
	ID      string `xml:"id,attr"`
	Version string `xml:"version,attr"`
}

func nugetDependencies(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	dependenciesXML nugetDependenciesXML,
) []PackageDependencyObservation {
	var dependencies []PackageDependencyObservation
	for _, group := range dependenciesXML.Groups {
		for _, dependency := range group.Dependencies {
			observation, ok := nugetDependencyObservation(ctx, identity, version, dependency)
			if !ok {
				continue
			}
			observation.TargetFramework = strings.TrimSpace(group.TargetFramework)
			dependencies = append(dependencies, observation)
		}
	}
	for _, dependency := range dependenciesXML.Direct {
		observation, ok := nugetDependencyObservation(ctx, identity, version, dependency)
		if ok {
			dependencies = append(dependencies, observation)
		}
	}
	return dependencies
}

func nugetDependencyObservation(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	dependency nugetDependency,
) (PackageDependencyObservation, bool) {
	name := strings.TrimSpace(dependency.ID)
	if name == "" {
		return PackageDependencyObservation{}, false
	}
	return dependencyObservation(
		ctx,
		identity,
		version,
		PackageIdentity{Ecosystem: EcosystemNuGet, Registry: ctx.Registry, RawName: name},
		dependency.Version,
		"runtime",
	), true
}

func nugetSourceHints(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	metadata nugetMetadata,
) []SourceHintObservation {
	var hints []SourceHintObservation
	if strings.TrimSpace(metadata.Repository.URL) != "" {
		hints = append(hints, sourceHintObservation(ctx, identity, version, "repository", metadata.Repository.URL, "nuget-repository-field"))
	}
	if strings.TrimSpace(metadata.ProjectURL) != "" {
		hints = append(hints, sourceHintObservation(ctx, identity, version, "homepage", metadata.ProjectURL, "nuget-project-url-field"))
	}
	return hints
}
