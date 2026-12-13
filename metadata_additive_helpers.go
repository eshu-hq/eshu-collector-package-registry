// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"strings"
)

func npmDistTagVersions(distTags map[string]string) (map[string]bool, string) {
	pinned := make(map[string]bool, len(distTags))
	latest := strings.TrimSpace(distTags["latest"])
	for _, rawVersion := range distTags {
		version := strings.TrimSpace(rawVersion)
		if version != "" {
			pinned[version] = true
		}
	}
	return pinned, latest
}

func extractNPMLicenses(license any, licenses any) []string {
	out := make([]string, 0)
	add := func(raw string) {
		trimmed := strings.TrimSpace(sanitizeText(raw))
		if trimmed == "" || len(trimmed) > 128 || strings.ContainsAny(trimmed, "\r\n") {
			return
		}
		out = appendUniqueString(out, trimmed)
	}
	extractValue := func(val any) {
		switch v := val.(type) {
		case string:
			add(v)
		case map[string]any:
			if t, ok := v["type"].(string); ok {
				add(t)
			}
		case []any:
			for _, item := range v {
				switch elem := item.(type) {
				case string:
					add(elem)
				case map[string]any:
					if t, ok := elem["type"].(string); ok {
						add(t)
					}
				}
			}
		}
	}
	extractValue(license)
	extractValue(licenses)
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractNPMMaintainers(entries []any) []string {
	if len(entries) == 0 {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		switch v := entry.(type) {
		case string:
			if name := sanitizeMaintainerName(v); name != "" {
				names = appendUniqueString(names, name)
			}
		case map[string]any:
			if raw, ok := v["name"].(string); ok {
				if name := sanitizeMaintainerName(raw); name != "" {
					names = appendUniqueString(names, name)
				}
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

func npmAttestationsPresent(dist npmDist) *bool {
	trimmed := bytes.TrimSpace(dist.Attestations)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) && !bytes.Equal(trimmed, []byte("{}")) {
		return boolPtr(true)
	}
	if strings.TrimSpace(dist.Tarball) != "" ||
		strings.TrimSpace(dist.Integrity) != "" ||
		strings.TrimSpace(dist.Shasum) != "" {
		return boolPtr(false)
	}
	return nil
}

func extractPyPILicenses(info pypiInfo) []string {
	if expr := strings.TrimSpace(sanitizeText(info.LicenseExpression)); expr != "" && !strings.ContainsAny(expr, "\r\n") && len(expr) <= 128 {
		return []string{expr}
	}
	if lic := strings.TrimSpace(sanitizeText(info.License)); lic != "" && !strings.ContainsAny(lic, "\r\n") && len(lic) <= 128 {
		return []string{lic}
	}
	return nil
}

func pypiVulnerabilityHints(
	ctx MetadataParserContext,
	identity PackageIdentity,
	vulnerabilities []pypiVulnerability,
) []VulnerabilityHintObservation {
	if len(vulnerabilities) == 0 {
		return nil
	}
	observations := make([]VulnerabilityHintObservation, 0, len(vulnerabilities))
	for _, v := range vulnerabilities {
		if v.Withdrawn != nil && strings.TrimSpace(*v.Withdrawn) != "" {
			continue
		}
		advisoryID := strings.TrimSpace(v.ID)
		if advisoryID == "" {
			continue
		}
		advisorySource := firstNonBlank(v.Source, "pypi")
		observations = append(observations, VulnerabilityHintObservation{
			Package:             identity,
			AdvisoryID:          advisoryID,
			AdvisorySource:      advisorySource,
			VulnerabilityID:     primaryVulnerabilityAlias(v.Aliases),
			FixedVersion:        strings.Join(compactPackageList(v.FixedIn), ", "),
			URL:                 sanitizeURL(v.Link),
			Summary:             sanitizeText(firstNonBlank(v.Summary, v.Details)),
			ScopeID:             ctx.ScopeID,
			GenerationID:        ctx.GenerationID,
			CollectorInstanceID: ctx.CollectorInstanceID,
			FencingToken:        ctx.FencingToken,
			ObservedAt:          ctx.ObservedAt,
			SourceURI:           ctx.SourceURI,
		})
	}
	return observations
}

func primaryVulnerabilityAlias(aliases []string) string {
	first := ""
	for _, alias := range aliases {
		trimmed := strings.TrimSpace(alias)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "CVE-") || strings.HasPrefix(trimmed, "GHSA-") {
			return trimmed
		}
		if first == "" {
			first = trimmed
		}
	}
	return first
}
