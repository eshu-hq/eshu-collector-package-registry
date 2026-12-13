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

// NewRepositoryHostingEnvelope builds the durable provider topology fact for a
// package repository or feed.
func NewRepositoryHostingEnvelope(observation RepositoryHostingObservation, sourceSystem string) (sdk.Fact, error) {
	if err := validateObservationBoundary(
		observation.ScopeID,
		observation.GenerationID,
		observation.CollectorInstanceID,
		"repository hosting observation",
	); err != nil {
		return sdk.Fact{}, err
	}
	provider := strings.TrimSpace(observation.Provider)
	if provider == "" {
		return sdk.Fact{}, fmt.Errorf("repository hosting provider must not be blank")
	}
	registry := normalizeRegistry(observation.Registry)
	if registry == "" {
		return sdk.Fact{}, fmt.Errorf("repository hosting registry must not be blank")
	}
	repository := strings.TrimSpace(observation.Repository)
	if repository == "" {
		return sdk.Fact{}, fmt.Errorf("repository hosting repository must not be blank")
	}
	repositoryType := strings.TrimSpace(observation.RepositoryType)
	repositoryID := provider + "://" + registry + "/" + repository

	stableFactKey := stableid.StableID(FactKindRepositoryHosting, map[string]any{
		"provider":        provider,
		"registry":        registry,
		"repository":      repository,
		"repository_type": repositoryType,
	})
	payload, err := factschema.EncodePackageRegistryRepositoryHosting(packageregistryv1.RepositoryHosting{
		Provider:            provider,
		Registry:            registry,
		Repository:          repository,
		RepositoryType:      optionalStringPtr(repositoryType),
		Ecosystem:           optionalStringPtr(string(observation.Ecosystem)),
		UpstreamID:          optionalStringPtr(observation.UpstreamID),
		UpstreamURL:         optionalStringPtr(sanitizeURL(observation.UpstreamURL)),
		CollectorInstanceID: stringPtr(observation.CollectorInstanceID),
		CorrelationAnchors:  correlationAnchors(repositoryID, strings.TrimSpace(observation.UpstreamID), sanitizeURL(observation.UpstreamURL)),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode repository hosting payload: %w", err)
	}

	return newFact(factInput{
		factKind:            FactKindRepositoryHosting,
		stableFactKey:       stableFactKey,
		schemaVersion:       SchemaVersion,
		scopeID:             observation.ScopeID,
		generationID:        observation.GenerationID,
		collectorInstanceID: observation.CollectorInstanceID,
		observedAt:          observation.ObservedAt,
		sourceSystem:        sourceSystem,
		sourceURI:           observation.SourceURI,
		sourceRecordID:      repositoryID,
		registry:            registry,
		payload:             payload,
	}), nil
}
