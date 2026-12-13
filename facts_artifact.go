// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	stableid "github.com/eshu-hq/eshu-sdk/factschema/identity"
	packageregistryv1 "github.com/eshu-hq/eshu-sdk/factschema/packageregistry/v1"
)

// NewPackageArtifactEnvelope builds the durable artifact fact for one package
// version artifact.
func NewPackageArtifactEnvelope(observation PackageArtifactObservation, sourceSystem string) (sdk.Fact, error) {
	pkg, version, versionID, err := packageVersionID(observation.Package, observation.Version, "package artifact")
	if err != nil {
		return sdk.Fact{}, err
	}
	if err := validateObservationBoundary(
		observation.ScopeID,
		observation.GenerationID,
		observation.CollectorInstanceID,
		"package artifact observation",
	); err != nil {
		return sdk.Fact{}, err
	}
	artifactKey := strings.TrimSpace(observation.ArtifactKey)
	if artifactKey == "" {
		return sdk.Fact{}, fmt.Errorf("package artifact key must not be blank")
	}

	stableFactKey := stableid.StableID(FactKindPackageArtifact, map[string]any{
		"artifact_key": artifactKey,
		"version_id":   versionID,
	})
	var sizePtr *int64
	if observation.SizeBytes > 0 {
		size := observation.SizeBytes
		sizePtr = &size
	}
	payload, err := factschema.EncodePackageRegistryPackageArtifact(packageregistryv1.PackageArtifact{
		PackageID:           pkg.PackageID,
		VersionID:           versionID,
		Version:             stringPtr(version),
		Ecosystem:           optionalStringPtr(string(pkg.Ecosystem)),
		Registry:            optionalStringPtr(pkg.Registry),
		ArtifactKey:         artifactKey,
		ArtifactType:        optionalStringPtr(observation.ArtifactType),
		ArtifactURL:         optionalStringPtr(sanitizeURL(observation.ArtifactURL)),
		ArtifactPath:        optionalStringPtr(observation.ArtifactPath),
		SizeBytes:           sizePtr,
		Hashes:              cloneStringMap(observation.Hashes),
		Classifier:          optionalStringPtr(observation.Classifier),
		PlatformTags:        cloneStrings(observation.PlatformTags),
		CollectorInstanceID: stringPtr(observation.CollectorInstanceID),
		CorrelationAnchors:  correlationAnchors(pkg.PackageID, versionID, artifactKey),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode package artifact payload: %w", err)
	}

	return newFact(factInput{
		factKind:            FactKindPackageArtifact,
		stableFactKey:       stableFactKey,
		schemaVersion:       SchemaVersion,
		scopeID:             observation.ScopeID,
		generationID:        observation.GenerationID,
		collectorInstanceID: observation.CollectorInstanceID,
		observedAt:          observation.ObservedAt,
		sourceSystem:        sourceSystem,
		sourceURI:           observation.SourceURI,
		sourceRecordID:      versionID + "#" + artifactKey,
		registry:            pkg.Registry,
		payload:             payload,
	}), nil
}
