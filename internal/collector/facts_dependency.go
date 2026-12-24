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

// NewPackageDependencyEnvelope builds the durable dependency fact for one
// source-reported package version dependency.
func NewPackageDependencyEnvelope(observation PackageDependencyObservation, sourceSystem string) (sdk.Fact, error) {
	pkg, version, versionID, err := packageVersionID(observation.Package, observation.Version, "package dependency")
	if err != nil {
		return sdk.Fact{}, err
	}
	dependency, err := NormalizePackageIdentity(observation.Dependency)
	if err != nil {
		return sdk.Fact{}, err
	}
	if err := validateObservationBoundary(
		observation.ScopeID,
		observation.GenerationID,
		observation.CollectorInstanceID,
		"package dependency observation",
	); err != nil {
		return sdk.Fact{}, err
	}

	dependencyType := strings.TrimSpace(observation.DependencyType)
	stableFactKey := stableid.StableID(FactKindPackageDependency, map[string]any{
		"dependency_package_id": dependency.PackageID,
		"dependency_range":      strings.TrimSpace(observation.Range),
		"dependency_type":       dependencyType,
		"excluded":              observation.Excluded,
		"marker":                strings.TrimSpace(observation.Marker),
		"optional":              observation.Optional,
		"target_framework":      strings.TrimSpace(observation.TargetFramework),
		"version_id":            versionID,
	})
	payload, err := factschema.EncodePackageRegistryPackageDependency(packageregistryv1.PackageDependency{
		PackageID:            pkg.PackageID,
		VersionID:            versionID,
		Version:              stringPtr(version),
		DependencyPackageID:  dependency.PackageID,
		DependencyEcosystem:  optionalStringPtr(string(dependency.Ecosystem)),
		DependencyRegistry:   optionalStringPtr(dependency.Registry),
		DependencyNamespace:  optionalStringPtr(dependency.Namespace),
		DependencyNormalized: optionalStringPtr(dependency.NormalizedName),
		DependencyPURL:       optionalStringPtr(dependency.PURL),
		DependencyBOMRef:     optionalStringPtr(dependency.BOMRef),
		DependencyManager:    optionalStringPtr(dependency.PackageManager),
		DependencyRange:      optionalStringPtr(observation.Range),
		DependencyType:       optionalStringPtr(dependencyType),
		Ecosystem:            optionalStringPtr(string(pkg.Ecosystem)),
		Registry:             optionalStringPtr(pkg.Registry),
		TargetFramework:      optionalStringPtr(observation.TargetFramework),
		Marker:               optionalStringPtr(observation.Marker),
		Optional:             boolPtr(observation.Optional),
		Excluded:             boolPtr(observation.Excluded),
		CollectorInstanceID:  stringPtr(observation.CollectorInstanceID),
		CorrelationAnchors:   correlationAnchors(pkg.PackageID, versionID, pkg.PURL, dependency.PackageID, dependency.PURL, dependency.BOMRef),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode package dependency payload: %w", err)
	}

	return newFact(factInput{
		factKind:            FactKindPackageDependency,
		stableFactKey:       stableFactKey,
		schemaVersion:       SchemaVersion,
		scopeID:             observation.ScopeID,
		generationID:        observation.GenerationID,
		collectorInstanceID: observation.CollectorInstanceID,
		observedAt:          observation.ObservedAt,
		sourceSystem:        sourceSystem,
		sourceURI:           observation.SourceURI,
		sourceRecordID:      versionID + "->" + dependency.PackageID,
		registry:            pkg.Registry,
		payload:             payload,
	}), nil
}
