// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ParseCargoPackageMetadata parses a crates.io crate response (or live-fetched
// crate + dependency bundle) into package, version, dependency, artifact, and
// source-hint observations.
func ParseCargoPackageMetadata(ctx MetadataParserContext, document []byte) (ParsedMetadata, error) {
	if err := validateParserContext(ctx, EcosystemCargo, "cargo crate"); err != nil {
		return ParsedMetadata{}, err
	}
	var crateDoc cargoCrateDocument
	if err := json.Unmarshal(document, &crateDoc); err != nil {
		return ParsedMetadata{}, fmt.Errorf("parse cargo crate metadata: %w", err)
	}
	name := strings.TrimSpace(crateDoc.Crate.ID)
	if name == "" {
		return ParsedMetadata{}, fmt.Errorf("cargo crate id must not be blank")
	}

	identity := PackageIdentity{Ecosystem: EcosystemCargo, Registry: ctx.Registry, RawName: name}
	pkgObs := packageObservation(ctx, identity)
	newestVer := strings.TrimSpace(crateDoc.Crate.MaxVersion)

	parsed := ParsedMetadata{
		Warnings: bundleWarningsToObservations(ctx, &identity, crateDoc.Warnings),
	}
	for _, entry := range crateDoc.Versions {
		ver := strings.TrimSpace(entry.Num)
		if ver == "" {
			continue
		}
		vo := versionObservation(ctx, identity, ver)
		vo.PublishedAt = parseTimestamp(entry.CreatedAt)
		vo.Yanked = entry.Yanked
		if lic := strings.TrimSpace(entry.License); lic != "" {
			vo.Licenses = []string{lic}
		}
		dlURL := cargoDownloadURL(ctx.Registry, name, ver, entry.DownloadPath)
		checksums := cargoChecksums(entry.Checksum)
		if dlURL != "" {
			vo.ArtifactURLs = []string{dlURL}
		}
		vo.Checksums = checksums
		if newestVer != "" && ver == newestVer {
			vo.Pinned = true
			vo.IsLatestTag = true
		}
		if len(pkgObs.Licenses) == 0 && len(vo.Licenses) > 0 {
			pkgObs.Licenses = cloneSanitizedStrings(vo.Licenses)
		}
		parsed.Versions = append(parsed.Versions, vo)
		if artifactKeyName := name + "-" + ver + ".crate"; dlURL != "" || checksums != nil {
			parsed.Artifacts = append(parsed.Artifacts, artifactObservation(
				ctx,
				identity,
				ver,
				artifactKeyName,
				"crate",
				dlURL,
				"",
				entry.CrateSize,
				checksums,
			))
		}
		for _, dep := range crateDoc.VersionDependencies[ver] {
			depName := strings.TrimSpace(dep.CrateID)
			if depName == "" {
				continue
			}
			depObs := dependencyObservation(
				ctx,
				identity,
				ver,
				PackageIdentity{Ecosystem: EcosystemCargo, Registry: ctx.Registry, RawName: depName},
				dep.Req,
				cargoDependencyKind(dep.Kind),
			)
			depObs.Optional = dep.Optional
			parsed.Dependencies = append(parsed.Dependencies, depObs)
		}
	}
	sortVersionObservationsDesc(parsed.Versions)
	parsed.Packages = []PackageObservation{pkgObs}
	hintVersion := firstNonBlank(newestVer, firstParsedVersion(parsed.Versions, ""))
	if repo := strings.TrimSpace(crateDoc.Crate.Repository); repo != "" {
		parsed.SourceHints = append(parsed.SourceHints, sourceHintObservation(ctx, identity, hintVersion, "repository", repo, "cargo-repository-field"))
	}
	if home := strings.TrimSpace(crateDoc.Crate.Homepage); home != "" {
		parsed.SourceHints = append(parsed.SourceHints, sourceHintObservation(ctx, identity, hintVersion, "homepage", home, "cargo-homepage-field"))
	}
	return parsed, nil
}

type cargoCrateDocument struct {
	Crate               cargoCrateMetadata                `json:"crate"`
	Versions            []cargoVersionMetadata            `json:"versions"`
	VersionDependencies map[string][]cargoDependencyEntry `json:"version_dependencies"`
	Warnings            []catalogWarningEntry             `json:"warnings,omitempty"`
}

type cargoCrateMetadata struct {
	ID         string `json:"id"`
	MaxVersion string `json:"max_version"`
	Repository string `json:"repository"`
	Homepage   string `json:"homepage"`
}

type cargoVersionMetadata struct {
	Num          string `json:"num"`
	CreatedAt    string `json:"created_at"`
	Yanked       bool   `json:"yanked"`
	License      string `json:"license"`
	DownloadPath string `json:"dl_path"`
	Checksum     string `json:"checksum"`
	CrateSize    int64  `json:"crate_size"`
}

type cargoDependenciesResponse struct {
	Dependencies []cargoDependencyEntry `json:"dependencies"`
}

type cargoDependencyEntry struct {
	CrateID  string `json:"crate_id"`
	Req      string `json:"req"`
	Kind     string `json:"kind"`
	Optional bool   `json:"optional"`
}

func cargoDownloadURL(registry, name, version, dlPath string) string {
	trimmedPath := strings.TrimSpace(dlPath)
	if trimmedPath == "" {
		return ""
	}
	if strings.HasPrefix(trimmedPath, "http://") || strings.HasPrefix(trimmedPath, "https://") {
		return sanitizeURL(trimmedPath)
	}
	base := strings.TrimRight(strings.TrimSpace(registry), "/")
	if base == "" {
		return ""
	}
	if !strings.HasPrefix(trimmedPath, "/") {
		trimmedPath = "/" + trimmedPath
	}
	_ = name
	_ = version
	return sanitizeURL(base + trimmedPath)
}

func cargoChecksums(sha256sum string) map[string]string {
	trimmed := strings.TrimSpace(sha256sum)
	if trimmed == "" {
		return nil
	}
	return map[string]string{"sha256": trimmed}
}

func cargoDependencyKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "dev", "development":
		return "development"
	case "build":
		return "build"
	default:
		return "runtime"
	}
}
