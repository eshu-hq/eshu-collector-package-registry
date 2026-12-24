// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	stableid "github.com/eshu-hq/eshu-sdk/factschema/identity"
	packageregistryv1 "github.com/eshu-hq/eshu-sdk/factschema/packageregistry/v1"
)

// NewRegistryEventEnvelope builds the durable source-reported registry event
// fact for one package or package version.
func NewRegistryEventEnvelope(observation RegistryEventObservation, sourceSystem string) (sdk.Fact, error) {
	pkg, version, versionID, err := optionalPackageVersionID(
		observation.Package,
		observation.Version,
	)
	if err != nil {
		return sdk.Fact{}, err
	}
	if err := validateObservationBoundary(
		observation.ScopeID,
		observation.GenerationID,
		observation.CollectorInstanceID,
		"registry event observation",
	); err != nil {
		return sdk.Fact{}, err
	}
	eventKey := strings.TrimSpace(observation.EventKey)
	if eventKey == "" {
		return sdk.Fact{}, fmt.Errorf("registry event key must not be blank")
	}
	eventType := strings.TrimSpace(observation.EventType)
	if eventType == "" {
		return sdk.Fact{}, fmt.Errorf("registry event type must not be blank")
	}
	artifactKey := strings.TrimSpace(observation.ArtifactKey)

	stableFactKey := stableid.StableID(FactKindRegistryEvent, map[string]any{
		"artifact_key": artifactKey,
		"event_key":    eventKey,
		"event_type":   eventType,
		"package_id":   pkg.PackageID,
		"version":      version,
	})
	occurredAt := ""
	if !observation.OccurredAt.IsZero() {
		occurredAt = observation.OccurredAt.UTC().Format(time.RFC3339)
	}
	payload, err := factschema.EncodePackageRegistryRegistryEvent(packageregistryv1.RegistryEvent{
		EventKey:            eventKey,
		EventType:           eventType,
		PackageID:           optionalStringPtr(pkg.PackageID),
		VersionID:           optionalStringPtr(versionID),
		Version:             optionalStringPtr(version),
		Ecosystem:           optionalStringPtr(string(pkg.Ecosystem)),
		Registry:            optionalStringPtr(pkg.Registry),
		ArtifactKey:         optionalStringPtr(artifactKey),
		Actor:               optionalStringPtr(observation.Actor),
		Message:             optionalStringPtr(sanitizeText(observation.Message)),
		OccurredAt:          optionalStringPtr(occurredAt),
		CollectorInstanceID: stringPtr(observation.CollectorInstanceID),
		CorrelationAnchors:  correlationAnchors(pkg.PackageID, versionID, eventKey, artifactKey),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode registry event payload: %w", err)
	}

	return newFact(factInput{
		factKind:            FactKindRegistryEvent,
		stableFactKey:       stableFactKey,
		schemaVersion:       SchemaVersion,
		scopeID:             observation.ScopeID,
		generationID:        observation.GenerationID,
		collectorInstanceID: observation.CollectorInstanceID,
		observedAt:          observation.ObservedAt,
		sourceSystem:        sourceSystem,
		sourceURI:           observation.SourceURI,
		sourceRecordID:      eventKey,
		registry:            pkg.Registry,
		payload:             payload,
	}), nil
}
