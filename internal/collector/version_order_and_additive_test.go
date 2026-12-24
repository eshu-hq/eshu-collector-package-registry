// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
)

func toFactschemaEnvelope(t *testing.T, fact sdk.Fact) factschema.Envelope {
	t.Helper()
	raw, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return factschema.Envelope{
		FactKind:         fact.Kind,
		SchemaVersion:    fact.SchemaVersion,
		StableFactKey:    fact.StableKey,
		SourceConfidence: string(fact.SourceConfidence),
		ObservedAt:       fact.ObservedAt,
		Payload:          payload,
	}
}

// TestAllNineFactKindsRoundTripThroughFactschemaDecoders fails before every
// builder encodes via factschema.EncodePackageRegistry* cleanly.
func TestAllNineFactKindsRoundTripThroughFactschemaDecoders(t *testing.T) {
	t.Parallel()

	scopeID, generationID, collectorID := parityBoundary()
	identity := parityIdentity()
	observedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	pkgFact, err := NewPackageEnvelope(PackageObservation{
		Identity:            identity,
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
		Licenses:            []string{"MIT"},
		Maintainers:         []string{"alice"},
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewPackageEnvelope() error = %v", err)
	}
	decodedPkg, err := factschema.DecodePackageRegistryPackage(toFactschemaEnvelope(t, pkgFact))
	if err != nil {
		t.Fatalf("DecodePackageRegistryPackage() error = %v", err)
	}
	if len(decodedPkg.Licenses) != 1 || decodedPkg.Licenses[0] != "MIT" {
		t.Fatalf("decoded package Licenses = %v, want [MIT]", decodedPkg.Licenses)
	}
	if len(decodedPkg.Maintainers) != 1 || decodedPkg.Maintainers[0] != "alice" {
		t.Fatalf("decoded package Maintainers = %v, want [alice]", decodedPkg.Maintainers)
	}

	attPresent := true
	verFact, err := NewPackageVersionEnvelope(PackageVersionObservation{
		Package:             identity,
		Version:             "1.3.0",
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
		PublishedAt:         observedAt,
		Licenses:            []string{"Apache-2.0"},
		AttestationsPresent: &attPresent,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewPackageVersionEnvelope() error = %v", err)
	}
	decodedVer, err := factschema.DecodePackageRegistryPackageVersion(toFactschemaEnvelope(t, verFact))
	if err != nil {
		t.Fatalf("DecodePackageRegistryPackageVersion() error = %v", err)
	}
	if len(decodedVer.Licenses) != 1 || decodedVer.Licenses[0] != "Apache-2.0" {
		t.Fatalf("decoded version Licenses = %v, want [Apache-2.0]", decodedVer.Licenses)
	}
	if decodedVer.AttestationsPresent == nil || !*decodedVer.AttestationsPresent {
		t.Fatalf("decoded version AttestationsPresent = %v, want true", decodedVer.AttestationsPresent)
	}

	depFact, err := NewPackageDependencyEnvelope(PackageDependencyObservation{
		Package:             identity,
		Version:             "1.3.0",
		Dependency:          PackageIdentity{Ecosystem: EcosystemNPM, Registry: "https://registry.npmjs.org", RawName: "dep-a"},
		Range:               "^1.0.0",
		DependencyType:      "runtime",
		Optional:            true,
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewPackageDependencyEnvelope() error = %v", err)
	}
	if _, hasExtra := depFact.Payload["source_record_package"]; hasExtra {
		t.Fatalf("dependency payload should encode cleanly via factschema without undocumented source_record_package key")
	}
	if _, err := factschema.DecodePackageRegistryPackageDependency(toFactschemaEnvelope(t, depFact)); err != nil {
		t.Fatalf("DecodePackageRegistryPackageDependency() error = %v", err)
	}

	artFact, err := NewPackageArtifactEnvelope(PackageArtifactObservation{
		Package:             identity,
		Version:             "1.3.0",
		ArtifactKey:         "left-pad-1.3.0.tgz",
		ArtifactType:        "tarball",
		ArtifactURL:         "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
		SizeBytes:           1234,
		Hashes:              map[string]string{"sha1": "deadbeef"},
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewPackageArtifactEnvelope() error = %v", err)
	}
	if _, err := factschema.DecodePackageRegistryPackageArtifact(toFactschemaEnvelope(t, artFact)); err != nil {
		t.Fatalf("DecodePackageRegistryPackageArtifact() error = %v", err)
	}

	hintFact, err := NewSourceHintEnvelope(SourceHintObservation{
		Package:             identity,
		Version:             "1.3.0",
		HintKind:            "repository",
		RawURL:              "https://github.com/example/left-pad",
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewSourceHintEnvelope() error = %v", err)
	}
	if _, err := factschema.DecodePackageRegistrySourceHint(toFactschemaEnvelope(t, hintFact)); err != nil {
		t.Fatalf("DecodePackageRegistrySourceHint() error = %v", err)
	}

	vulnFact, err := NewVulnerabilityHintEnvelope(VulnerabilityHintObservation{
		Package:             identity,
		AdvisoryID:          "PYSEC-2026-1",
		AdvisorySource:      "osv",
		VulnerabilityID:     "CVE-2026-0001",
		FixedVersion:        "2.0.0",
		URL:                 "https://osv.dev/vulnerability/PYSEC-2026-1",
		Summary:             "example issue",
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewVulnerabilityHintEnvelope() error = %v", err)
	}
	if _, exists := vulnFact.Payload["published_at"]; exists {
		t.Fatalf("zero PublishedAt should be omitted via factschema pointer encoding, got %v", vulnFact.Payload["published_at"])
	}
	if _, err := factschema.DecodePackageRegistryVulnerabilityHint(toFactschemaEnvelope(t, vulnFact)); err != nil {
		t.Fatalf("DecodePackageRegistryVulnerabilityHint() error = %v", err)
	}

	evtFact, err := NewRegistryEventEnvelope(RegistryEventObservation{
		Package:             identity,
		Version:             "1.3.0",
		EventKey:            "evt-1",
		EventType:           "publish",
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewRegistryEventEnvelope() error = %v", err)
	}
	if _, exists := evtFact.Payload["occurred_at"]; exists {
		t.Fatalf("zero OccurredAt should be omitted via factschema pointer encoding, got %v", evtFact.Payload["occurred_at"])
	}
	if _, err := factschema.DecodePackageRegistryRegistryEvent(toFactschemaEnvelope(t, evtFact)); err != nil {
		t.Fatalf("DecodePackageRegistryRegistryEvent() error = %v", err)
	}

	hostFact, err := NewRepositoryHostingEnvelope(RepositoryHostingObservation{
		Provider:            "jfrog",
		Registry:            "https://registry.example",
		Repository:          "npm-local",
		Ecosystem:           EcosystemNPM,
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewRepositoryHostingEnvelope() error = %v", err)
	}
	if _, err := factschema.DecodePackageRegistryRepositoryHosting(toFactschemaEnvelope(t, hostFact)); err != nil {
		t.Fatalf("DecodePackageRegistryRepositoryHosting() error = %v", err)
	}

	warnFact, err := NewWarningEnvelope(WarningObservation{
		WarningKey:          "w1",
		WarningCode:         "version_limit_truncated",
		Severity:            "warning",
		Message:             "truncated",
		Ecosystem:           EcosystemNPM,
		ScopeID:             scopeID,
		GenerationID:        generationID,
		CollectorInstanceID: collectorID,
		ObservedAt:          observedAt,
	}, paritySourceSystem)
	if err != nil {
		t.Fatalf("NewWarningEnvelope() error = %v", err)
	}
	if _, err := factschema.DecodePackageRegistryWarning(toFactschemaEnvelope(t, warnFact)); err != nil {
		t.Fatalf("DecodePackageRegistryWarning() error = %v", err)
	}
}

// TestNPMVersionTruncationPreservesLatestAndDistTags proves lexicographic
// truncation no longer drops newest releases or dist-tag targets, captures
// time/license/maintainers/dist.attestations without leaking email addresses,
// and returns ResultPartial with accurate WarningCount.
func TestNPMVersionTruncationPreservesLatestAndDistTags(t *testing.T) {
	t.Parallel()

	packument := `{
		"name": "widget",
		"dist-tags": {"latest": "2.10.0", "lts": "1.9.0"},
		"license": "MIT",
		"maintainers": [
			{"name": "alice", "email": "alice-secret@example.invalid"},
			{"name": "bob@example.invalid", "email": "bob@example.invalid"},
			"carol <carol@example.invalid>"
		],
		"time": {
			"created": "2020-01-01T00:00:00Z",
			"modified": "2026-10-01T00:00:00Z",
			"0.0.1": "2020-01-01T00:00:00Z",
			"0.1.0": "2020-02-01T00:00:00Z",
			"1.9.0": "2023-05-01T00:00:00Z",
			"2.2.0": "2025-01-01T00:00:00Z",
			"2.10.0": "2026-10-01T00:00:00Z"
		},
		"versions": {
			"0.0.1": {"dist": {"tarball": "https://registry.npmjs.org/widget/-/widget-0.0.1.tgz"}},
			"0.1.0": {"dist": {"tarball": "https://registry.npmjs.org/widget/-/widget-0.1.0.tgz"}},
			"1.9.0": {"license": {"type": "BSD-3-Clause"}, "dist": {"tarball": "https://registry.npmjs.org/widget/-/widget-1.9.0.tgz"}},
			"2.2.0": {"dist": {"tarball": "https://registry.npmjs.org/widget/-/widget-2.2.0.tgz"}},
			"2.10.0": {
				"license": "Apache-2.0",
				"dist": {
					"tarball": "https://registry.npmjs.org/widget/-/widget-2.10.0.tgz",
					"attestations": {"url": "https://registry.npmjs.org/-/npm/v1/attestations/widget@2.10.0"}
				}
			}
		}
	}`

	const scopeID = "npm://registry.npmjs.org/widget"
	const metadataURL = "https://registry.invalid/widget"
	handler := Handler{
		Provider: stubProvider{documents: map[string]MetadataDocument{
			metadataURL: {Body: []byte(packument), SourceURI: metadataURL, ObservedAt: time.Now().UTC()},
		}},
		Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
	}
	target := npmTarget(scopeID, metadataURL)
	target["packages"] = []any{"widget"}
	target["version_limit"] = 3
	claim := testClaim(scopeID)
	result := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          testConfig(target),
	})

	if result.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial when versions are truncated", result.State)
	}
	if len(result.Statuses) != 1 || result.Statuses[0].WarningCount != 1 {
		t.Fatalf("Statuses = %+v, want WarningCount = 1", result.Statuses)
	}

	keptVersions := map[string]map[string]any{}
	var pkgPayload map[string]any
	for _, fact := range result.Facts {
		switch fact.Kind {
		case FactKindPackage:
			pkgPayload = fact.Payload
		case FactKindPackageVersion:
			v := mustPayloadString(t, fact.Payload, "version")
			keptVersions[v] = fact.Payload
		}
	}
	for _, wantVer := range []string{"2.10.0", "2.2.0", "1.9.0"} {
		if _, ok := keptVersions[wantVer]; !ok {
			t.Fatalf("keptVersions = %v, want %q preserved over 0.0.1/0.1.0", keptVersions, wantVer)
		}
	}
	if _, ok := keptVersions["0.0.1"]; ok {
		t.Fatalf("oldest version 0.0.1 should have been truncated")
	}
	if keptVersions["2.10.0"]["published_at"] != "2026-10-01T00:00:00Z" {
		t.Fatalf("2.10.0 published_at = %v, want 2026-10-01T00:00:00Z", keptVersions["2.10.0"]["published_at"])
	}
	gotAttest, attestOK := keptVersions["2.10.0"]["attestations_present"].(bool)
	if !attestOK || !gotAttest {
		t.Fatalf("2.10.0 attestations_present = %v, want true", keptVersions["2.10.0"]["attestations_present"])
	}
	rawResult, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if strings.Contains(string(rawResult), "@example.invalid") {
		t.Fatalf("maintainer email address leaked into emitted facts: %s", string(rawResult))
	}
	maintainers, maintOK := pkgPayload["maintainers"].([]string)
	if !maintOK || len(maintainers) != 2 || maintainers[0] != "alice" || maintainers[1] != "carol" {
		t.Fatalf("maintainers = %v, want [alice carol] (email-shaped entries dropped)", maintainers)
	}
}

// TestPyPIAttributesToInfoVersionAndEmitsVulnerabilities pins AC3 & AC4 for
// PyPI: requires_dist and project_urls attach to info.version (not Releases[0]),
// newest versions survive VersionLimit, and vulnerabilities become hints.
func TestPyPIAttributesToInfoVersionAndEmitsVulnerabilities(t *testing.T) {
	t.Parallel()

	doc := `{
		"info": {
			"name": "requests",
			"version": "2.32.3",
			"license_expression": "Apache-2.0",
			"requires_dist": ["urllib3>=1.21.1,<3"],
			"project_urls": {"Source": "https://github.com/psf/requests"}
		},
		"releases": {
			"0.0.1": [{"packagetype": "sdist", "url": "https://files.pythonhosted.org/0.0.1.tar.gz", "upload_time_iso_8601": "2011-01-01T00:00:00Z"}],
			"2.31.0": [{"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/2.31.0.whl", "upload_time_iso_8601": "2023-05-22T00:00:00Z"}],
			"2.32.3": [{"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/2.32.3.whl", "upload_time_iso_8601": "2024-05-29T00:00:00Z"}]
		},
		"vulnerabilities": [
			{
				"id": "PYSEC-2023-74",
				"aliases": ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q"],
				"details": "Leaked Proxy-Authorization header on redirect.",
				"fixed_in": ["2.31.0"],
				"link": "https://osv.dev/vulnerability/PYSEC-2023-74",
				"source": "osv",
				"summary": null,
				"withdrawn": null
			}
		]
	}`

	ctx := ratchetParserContext(EcosystemPyPI)
	parsed, err := ParsePyPIProjectMetadata(ctx, []byte(doc))
	if err != nil {
		t.Fatalf("ParsePyPIProjectMetadata() error = %v", err)
	}
	if len(parsed.Dependencies) != 1 || parsed.Dependencies[0].Version != "2.32.3" {
		t.Fatalf("Dependencies = %+v, want Version=2.32.3 (info.version)", parsed.Dependencies)
	}
	if len(parsed.SourceHints) != 1 || parsed.SourceHints[0].Version != "2.32.3" {
		t.Fatalf("SourceHints = %+v, want Version=2.32.3 (info.version)", parsed.SourceHints)
	}
	if len(parsed.Vulnerables) != 1 {
		t.Fatalf("Vulnerables = %+v, want 1 vulnerability_hint", parsed.Vulnerables)
	}
	vuln := parsed.Vulnerables[0]
	if vuln.AdvisoryID != "PYSEC-2023-74" || vuln.VulnerabilityID != "CVE-2023-32681" || vuln.FixedVersion != "2.31.0" {
		t.Fatalf("vuln = %+v, want PYSEC-2023-74 / CVE-2023-32681 / 2.31.0", vuln)
	}
	if len(parsed.Packages[0].Licenses) != 1 || parsed.Packages[0].Licenses[0] != "Apache-2.0" {
		t.Fatalf("package Licenses = %v, want [Apache-2.0]", parsed.Packages[0].Licenses)
	}
}

// TestParseSettingsAcceptsHostGitHubAppTokenAndSnakeCaseLimits pins AC6
// config parsing requirements.
func TestParseSettingsAcceptsHostGitHubAppTokenAndSnakeCaseLimits(t *testing.T) {
	t.Parallel()

	const mintedSecret = "ghs_minted_token_sentinel_48"
	cfg := map[string]any{
		"host_github_app_token": map[string]any{
			"token":    mintedSecret,
			"scope_id": "npm://npm.pkg.github.com/@org/pkg",
		},
		"targets": []any{
			map[string]any{
				"provider":     "github",
				"ecosystem":    "npm",
				"registry":     "https://npm.pkg.github.com",
				"scope_id":     "npm://npm.pkg.github.com/@org/pkg",
				"packages":     []any{"@org/pkg"},
				"visibility":   "private",
				"auth_mode":    "host_minted",
				"metadata_url": "https://npm.pkg.github.com/@org%2Fpkg",
			},
		},
		"limits": map[string]any{
			"max_records_per_claim": 1000,
			"max_payload_bytes":     65536,
			"max_result_bytes":      2097152,
			"claim_timeout_seconds": 120,
		},
	}

	settings, err := ParseSettings(cfg, "collector-1", func(string) string { return "" })
	if err != nil {
		t.Fatalf("ParseSettings() error = %v", err)
	}
	if settings.Targets[0].BearerToken != mintedSecret {
		t.Fatal("host_github_app_token was not attached as BearerToken")
	}
	if settings.Limits.MaxRecordsPerClaim != 1000 || settings.Limits.ClaimTimeoutSeconds != 120 {
		t.Fatalf("snake_case limits = %+v, want 1000 / 120s", settings.Limits)
	}

	// Mismatched host_github_app_token scope must fail closed without leaking the token.
	cfg["host_github_app_token"] = map[string]any{
		"token":    mintedSecret,
		"scope_id": "npm://npm.pkg.github.com/@other/pkg",
	}
	if _, err := ParseSettings(cfg, "collector-1", func(string) string { return "" }); err == nil {
		t.Fatal("ParseSettings(mismatched scope_id) error = nil, want rejection")
	} else if strings.Contains(err.Error(), mintedSecret) {
		t.Fatalf("error %q leaked minted token", err.Error())
	}
}

// TestPartialResultEnforcesRecordAndPayloadBudgets proves partial results
// honor MaxRecordsPerClaim and MaxPayloadBytes before returning ResultPartial.
func TestPartialResultEnforcesRecordAndPayloadBudgets(t *testing.T) {
	t.Parallel()

	claim := testClaim("npm://registry.npmjs.org/left-pad")
	started := time.Now().UTC()
	settings := Settings{CollectorInstanceID: "package-registry-qa", Limits: DefaultResourceUse()}

	tightRecords := settings
	tightRecords.Limits.MaxRecordsPerClaim = 1
	if got := (Handler{}).partialResult(claim, tightRecords, validCompleteFacts(t), 1, started); got.State != sdk.ResultTerminal || got.Statuses[0].FailureClass != FailureRecordBudget {
		t.Fatalf("partialResult(over record budget) = %+v, want terminal %q", got.Statuses, FailureRecordBudget)
	}

	tightPayload := settings
	tightPayload.Limits.MaxPayloadBytes = 16
	if got := (Handler{}).partialResult(claim, tightPayload, validCompleteFacts(t), 1, started); got.State != sdk.ResultTerminal || got.Statuses[0].FailureClass != FailurePayloadBudget {
		t.Fatalf("partialResult(over payload budget) = %+v, want terminal %q", got.Statuses, FailurePayloadBudget)
	}
}
