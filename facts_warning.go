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

// NewWarningEnvelope builds the durable warning fact for one non-fatal
// package-registry collection issue.
func NewWarningEnvelope(observation WarningObservation, sourceSystem string) (sdk.Fact, error) {
	if err := validateObservationBoundary(
		observation.ScopeID,
		observation.GenerationID,
		observation.CollectorInstanceID,
		"warning observation",
	); err != nil {
		return sdk.Fact{}, err
	}
	warningKey := strings.TrimSpace(observation.WarningKey)
	if warningKey == "" {
		return sdk.Fact{}, fmt.Errorf("warning key must not be blank")
	}
	warningCode := strings.TrimSpace(observation.WarningCode)
	if warningCode == "" {
		return sdk.Fact{}, fmt.Errorf("warning code must not be blank")
	}

	ecosystem := strings.TrimSpace(string(observation.Ecosystem))
	var registryValue, packageIDValue, versionValue, versionIDValue string
	anchors := correlationAnchors(observation.ScopeID)
	stableIdentity := map[string]any{
		"scope_id":     observation.ScopeID,
		"warning_code": warningCode,
		"warning_key":  warningKey,
	}
	if observation.Package != nil {
		normalized, err := NormalizePackageIdentity(*observation.Package)
		if err != nil {
			return sdk.Fact{}, err
		}
		versionValue = strings.TrimSpace(observation.Version)
		if versionValue != "" {
			versionIDValue = normalized.PackageID + "@" + versionValue
		}
		ecosystem = string(normalized.Ecosystem)
		registryValue = normalized.Registry
		packageIDValue = normalized.PackageID
		anchors = correlationAnchors(observation.ScopeID, normalized.PackageID, versionIDValue)
		stableIdentity["package_id"] = normalized.PackageID
		stableIdentity["version"] = versionValue
	}
	payload, err := factschema.EncodePackageRegistryWarning(packageregistryv1.Warning{
		WarningKey:          warningKey,
		WarningCode:         warningCode,
		Severity:            optionalStringPtr(observation.Severity),
		Message:             optionalStringPtr(sanitizeText(observation.Message)),
		Ecosystem:           optionalStringPtr(ecosystem),
		Registry:            optionalStringPtr(registryValue),
		PackageID:           optionalStringPtr(packageIDValue),
		Version:             optionalStringPtr(versionValue),
		VersionID:           optionalStringPtr(versionIDValue),
		CollectorInstanceID: stringPtr(observation.CollectorInstanceID),
		CorrelationAnchors:  anchors,
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode warning payload: %w", err)
	}

	stableFactKey := stableid.StableID(FactKindWarning, stableIdentity)
	return newFact(factInput{
		factKind:            FactKindWarning,
		stableFactKey:       stableFactKey,
		schemaVersion:       SchemaVersion,
		scopeID:             observation.ScopeID,
		generationID:        observation.GenerationID,
		collectorInstanceID: observation.CollectorInstanceID,
		observedAt:          observation.ObservedAt,
		sourceSystem:        sourceSystem,
		sourceURI:           observation.SourceURI,
		sourceRecordID:      warningKey,
		registry:            registryValue,
		payload:             payload,
	}), nil
}
