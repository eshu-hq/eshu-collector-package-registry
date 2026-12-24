// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path"
	"strings"
)

// ParseMavenPackageMetadata parses one Maven POM XML fixture or live
// multi-version Maven bundle into reported package, version, dependency,
// artifact, and source-hint observations.
func ParseMavenPackageMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	if err := validateParserContext(ctx, EcosystemMaven, "maven package"); err != nil {
		return ParsedMetadata{}, err
	}
	if trimmed := bytes.TrimSpace(document); len(trimmed) > 0 && trimmed[0] == '{' {
		return parseMavenBundleMetadata(ctx, trimmed)
	}
	var project mavenProject
	if err := xml.Unmarshal(document, &project); err != nil {
		return ParsedMetadata{}, fmt.Errorf("parse maven package metadata: %w", err)
	}
	groupID := firstNonBlank(project.GroupID, project.Parent.GroupID)
	artifactID := strings.TrimSpace(project.ArtifactID)
	version := firstNonBlank(project.Version, project.Parent.Version)
	if groupID == "" || artifactID == "" {
		return ParsedMetadata{}, fmt.Errorf("maven package metadata requires groupId and artifactId")
	}

	identity := PackageIdentity{
		Ecosystem: EcosystemMaven,
		Registry:  ctx.Registry,
		RawName:   artifactID,
		Namespace: groupID,
	}
	parsed := ParsedMetadata{
		Packages: []PackageObservation{packageObservation(ctx, identity)},
	}
	if version != "" {
		versionObservation := versionObservation(ctx, identity, version)
		artifact := mavenArtifactObservation(ctx, identity, version, project.Packaging)
		versionObservation.ArtifactURLs = appendUniqueString(versionObservation.ArtifactURLs, artifact.ArtifactURL)
		parsed.Versions = append(parsed.Versions, versionObservation)
		parsed.Artifacts = append(parsed.Artifacts, artifact)
	}
	parsed.Dependencies = mavenDependencies(ctx, identity, version, project.Dependencies)
	parsed.SourceHints = mavenSourceHints(ctx, identity, version, project)
	return parsed, nil
}

type mavenLiveBundle struct {
	GroupID    string                `json:"group_id"`
	ArtifactID string                `json:"artifact_id"`
	Latest     string                `json:"latest"`
	Release    string                `json:"release"`
	Versions   []string              `json:"versions"`
	POMs       []mavenPOMEntry       `json:"poms"`
	Warnings   []catalogWarningEntry `json:"warnings,omitempty"`
}

type mavenPOMEntry struct {
	Version string `json:"version"`
	POMXML  string `json:"pom_xml"`
}

func parseMavenBundleMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	var bundle mavenLiveBundle
	if err := json.Unmarshal(document, &bundle); err != nil {
		return ParsedMetadata{}, fmt.Errorf("parse maven live bundle: %w", err)
	}
	groupID := strings.TrimSpace(bundle.GroupID)
	artifactID := strings.TrimSpace(bundle.ArtifactID)
	if groupID == "" || artifactID == "" {
		return ParsedMetadata{}, fmt.Errorf("maven package metadata requires groupId and artifactId")
	}
	identity := PackageIdentity{
		Ecosystem: EcosystemMaven,
		Registry:  ctx.Registry,
		RawName:   artifactID,
		Namespace: groupID,
	}
	parsed := ParsedMetadata{
		Packages: []PackageObservation{packageObservation(ctx, identity)},
		Warnings: bundleWarningsToObservations(ctx, &identity, bundle.Warnings),
	}
	pomByVersion := make(map[string]mavenProject, len(bundle.POMs))
	for _, entry := range bundle.POMs {
		ver := strings.TrimSpace(entry.Version)
		if ver == "" {
			continue
		}
		var project mavenProject
		if err := xml.Unmarshal([]byte(entry.POMXML), &project); err != nil {
			return ParsedMetadata{}, fmt.Errorf("parse maven pom xml for version %q: %w", ver, err)
		}
		pomByVersion[ver] = project
	}

	releaseVer := strings.TrimSpace(bundle.Release)
	latestVer := strings.TrimSpace(bundle.Latest)
	seen := map[string]bool{}
	allVersions := append([]string{}, bundle.Versions...)
	for _, entry := range bundle.POMs {
		allVersions = append(allVersions, entry.Version)
	}
	for _, rawVer := range allVersions {
		ver := strings.TrimSpace(rawVer)
		if ver == "" || seen[ver] {
			continue
		}
		seen[ver] = true
		vo := versionObservation(ctx, identity, ver)
		if (releaseVer != "" && ver == releaseVer) || (latestVer != "" && ver == latestVer) {
			vo.Pinned = true
		}
		if ver == releaseVer || (releaseVer == "" && ver == latestVer) {
			vo.IsLatestTag = true
		}
		if project, ok := pomByVersion[ver]; ok {
			artifact := mavenArtifactObservation(ctx, identity, ver, project.Packaging)
			vo.ArtifactURLs = appendUniqueString(vo.ArtifactURLs, artifact.ArtifactURL)
			parsed.Artifacts = append(parsed.Artifacts, artifact)
			parsed.Dependencies = append(parsed.Dependencies, mavenDependencies(ctx, identity, ver, project.Dependencies)...)
			parsed.SourceHints = append(parsed.SourceHints, mavenSourceHints(ctx, identity, ver, project)...)
		}
		parsed.Versions = append(parsed.Versions, vo)
	}
	sortVersionObservationsDesc(parsed.Versions)
	return parsed, nil
}

type mavenProject struct {
	GroupID      string            `xml:"groupId"`
	ArtifactID   string            `xml:"artifactId"`
	Version      string            `xml:"version"`
	Packaging    string            `xml:"packaging"`
	URL          string            `xml:"url"`
	Parent       mavenParent       `xml:"parent"`
	SCM          mavenSCM          `xml:"scm"`
	Dependencies []mavenDependency `xml:"dependencies>dependency"`
}

type mavenParent struct {
	GroupID string `xml:"groupId"`
	Version string `xml:"version"`
}

type mavenSCM struct {
	URL          string `xml:"url"`
	Connection   string `xml:"connection"`
	DeveloperURL string `xml:"developerConnection"`
}

type mavenDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
	Classifier string `xml:"classifier"`
}

func mavenArtifactObservation(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	packaging string,
) PackageArtifactObservation {
	artifactType := firstNonBlank(packaging, "jar")
	artifactKey := path.Join(
		strings.ReplaceAll(identity.Namespace, ".", "/"),
		identity.RawName,
		version,
		identity.RawName+"-"+version+"."+artifactType,
	)
	return artifactObservation(ctx, identity, version, artifactKey, artifactType, "", artifactKey, 0, nil)
}

func mavenDependencies(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	rawDependencies []mavenDependency,
) []PackageDependencyObservation {
	dependencies := make([]PackageDependencyObservation, 0, len(rawDependencies))
	for _, dependency := range rawDependencies {
		groupID := strings.TrimSpace(dependency.GroupID)
		artifactID := strings.TrimSpace(dependency.ArtifactID)
		if groupID == "" || artifactID == "" {
			continue
		}
		observation := dependencyObservation(
			ctx,
			identity,
			version,
			PackageIdentity{
				Ecosystem:  EcosystemMaven,
				Registry:   ctx.Registry,
				RawName:    artifactID,
				Namespace:  groupID,
				Classifier: strings.TrimSpace(dependency.Classifier),
			},
			dependency.Version,
			firstNonBlank(dependency.Scope, "compile"),
		)
		observation.Optional = strings.EqualFold(strings.TrimSpace(dependency.Optional), "true")
		dependencies = append(dependencies, observation)
	}
	return dependencies
}

func mavenSourceHints(
	ctx MetadataParserContext,
	identity PackageIdentity,
	version string,
	project mavenProject,
) []SourceHintObservation {
	var hints []SourceHintObservation
	if scmURL := mavenSCMURL(project.SCM); scmURL != "" {
		hints = append(hints, sourceHintObservation(ctx, identity, version, "repository", scmURL, "maven-scm-field"))
	}
	if strings.TrimSpace(project.URL) != "" {
		hints = append(hints, sourceHintObservation(ctx, identity, version, "homepage", project.URL, "maven-url-field"))
	}
	return hints
}

func mavenSCMURL(scm mavenSCM) string {
	raw := firstNonBlank(scm.URL, scm.Connection, scm.DeveloperURL)
	raw = strings.TrimPrefix(raw, "scm:git:")
	raw = strings.TrimPrefix(raw, "scm:")
	return raw
}
