// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// configFingerprint is the SHA-256 hex digest of every non-secret setting that
// changes which facts one claim emits: the claim scope, the effective target
// (with the default limits applied), the derived-target block when the target
// was derived, the result budgets, and the fact schema version. A stored
// cursor is trusted only while this digest is unchanged, so editing a target,
// a limit, or the schema forces a full read.
//
// Credentials never enter it: no username, password, bearer token, host
// token, or env variable name. URLs pass through fingerprintURL first, so a
// userinfo or query secret cannot reach the hash. The digest is one-way, so
// the cursor carries no URL, package name, or id.
func configFingerprint(claim sdk.Claim, settings Settings, target FetchTarget, derived bool) string {
	document := struct {
		Scheme         string   `json:"scheme"`
		SchemaVersion  string   `json:"schema_version"`
		ScopeID        string   `json:"scope_id"`
		InstanceID     string   `json:"instance_id"`
		SourceSystem   string   `json:"source_system"`
		Provider       string   `json:"provider"`
		Ecosystem      string   `json:"ecosystem"`
		Registry       string   `json:"registry"`
		Namespace      string   `json:"namespace"`
		Packages       []string `json:"packages"`
		PackageLimit   int      `json:"package_limit"`
		VersionLimit   int      `json:"version_limit"`
		Visibility     string   `json:"visibility"`
		SourceURI      string   `json:"source_uri"`
		MetadataURL    string   `json:"metadata_url"`
		APIURL         string   `json:"api_url"`
		RegistryURL    string   `json:"registry_url"`
		DocumentFormat string   `json:"document_format"`
		DiscoveryMode  string   `json:"discovery_mode"`
		Repository     string   `json:"repository"`
		OwnerType      string   `json:"owner_type"`
		AuthMode       string   `json:"auth_mode"`
		Derived        bool     `json:"derived"`
		DerivedBlock   string   `json:"derived_block"`
		MaxRecords     int      `json:"max_records_per_claim"`
		MaxPayload     int      `json:"max_payload_bytes"`
		MaxResult      int      `json:"max_result_bytes"`
	}{
		Scheme:         "package-registry-config-fingerprint-v1",
		SchemaVersion:  SchemaVersion,
		ScopeID:        strings.TrimSpace(claim.Scope.ID),
		InstanceID:     settings.CollectorInstanceID,
		SourceSystem:   claimSourceSystem(claim),
		Provider:       target.Base.Provider,
		Ecosystem:      string(target.Base.Ecosystem),
		Registry:       fingerprintURL(target.Base.Registry),
		Namespace:      target.Base.Namespace,
		Packages:       sortedStrings(target.Base.Packages),
		PackageLimit:   targetPackageLimit(target),
		VersionLimit:   targetVersionLimit(target),
		Visibility:     string(target.Base.Visibility),
		SourceURI:      fingerprintURL(target.Base.SourceURI),
		MetadataURL:    fingerprintURL(target.MetadataURL),
		APIURL:         fingerprintURL(target.APIURL),
		RegistryURL:    fingerprintURL(target.RegistryURL),
		DocumentFormat: target.DocumentFormat,
		DiscoveryMode:  target.DiscoveryMode,
		Repository:     target.Repository,
		OwnerType:      target.OwnerType,
		AuthMode:       target.AuthMode,
		Derived:        derived,
		DerivedBlock:   derivedFingerprint(derived, settings.DerivedTargets),
		MaxRecords:     settings.Limits.MaxRecordsPerClaim,
		MaxPayload:     settings.Limits.MaxPayloadBytes,
		MaxResult:      settings.Limits.MaxResultBytes,
	}
	raw, err := json.Marshal(document)
	if err != nil {
		// A struct of strings, ints, and bools always marshals. The fixed
		// marker keeps the fingerprint non-empty and unequal to any stored one.
		return "unmarshalable"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func derivedFingerprint(derived bool, config DerivedTargetConfig) string {
	if !derived {
		return ""
	}
	ecosystems := make([]string, 0, len(config.Ecosystems))
	for _, ecosystem := range config.Ecosystems {
		ecosystems = append(ecosystems, string(ecosystem))
	}
	slices.Sort(ecosystems)
	raw, err := json.Marshal(map[string]any{
		"ecosystems":    ecosystems,
		"package_limit": config.PackageLimit,
		"version_limit": config.VersionLimit,
	})
	if err != nil {
		return "unmarshalable"
	}
	return string(raw)
}

// fingerprintURL drops userinfo, query, and fragment so a credential embedded
// in a configured URL never reaches the fingerprint input. A value that still
// carries userinfo after that and cannot be parsed is replaced by a constant.
func fingerprintURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if cut := strings.IndexAny(trimmed, "?#"); cut >= 0 {
		trimmed = trimmed[:cut]
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
		parsed.User = nil
		return parsed.String()
	}
	if strings.Contains(trimmed, "@") {
		return "<redacted>"
	}
	return trimmed
}

func sortedStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, strings.TrimSpace(value))
	}
	slices.Sort(out)
	return out
}
