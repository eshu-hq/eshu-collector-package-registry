// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"github.com/eshu-hq/eshu-sdk/factschema/packageidentity"
)

// Ecosystem identifies the package-native contract used to normalize identity.
// It aliases the SDK canonical type so this collector derives the same package
// IDs as every other SDK consumer without carrying a local clone of the
// normalization rules.
type Ecosystem = packageidentity.Ecosystem

const (
	// EcosystemNPM identifies npm package metadata.
	EcosystemNPM = packageidentity.EcosystemNPM
	// EcosystemPyPI identifies Python package metadata.
	EcosystemPyPI = packageidentity.EcosystemPyPI
	// EcosystemGoModule identifies Go module proxy metadata.
	EcosystemGoModule = packageidentity.EcosystemGoModule
	// EcosystemMaven identifies Maven repository metadata.
	EcosystemMaven = packageidentity.EcosystemMaven
	// EcosystemNuGet identifies NuGet V3 feed metadata.
	EcosystemNuGet = packageidentity.EcosystemNuGet
	// EcosystemComposer identifies PHP Composer package metadata.
	EcosystemComposer = packageidentity.EcosystemComposer
	// EcosystemRubyGems identifies RubyGems package metadata.
	EcosystemRubyGems = packageidentity.EcosystemRubyGems
	// EcosystemCargo identifies Rust Cargo crate metadata.
	EcosystemCargo = packageidentity.EcosystemCargo
	// EcosystemSwift identifies Swift Package Manager source package metadata.
	EcosystemSwift = packageidentity.EcosystemSwift
	// EcosystemHex identifies Hex package metadata.
	EcosystemHex = packageidentity.EcosystemHex
	// EcosystemPub identifies Dart Pub package metadata.
	EcosystemPub = packageidentity.EcosystemPub
	// EcosystemOS identifies distro package metadata.
	EcosystemOS = packageidentity.EcosystemOS
	// EcosystemGeneric identifies provider-specific generic package metadata.
	EcosystemGeneric = packageidentity.EcosystemGeneric
)

// RawIdentity is the source-observed package identity tuple.
type RawIdentity = packageidentity.RawIdentity

// Identity is the normalized package identity used for stable joins.
type Identity = packageidentity.Identity

// NormalizePackageIdentity applies ecosystem-specific identity rules before
// facts are assigned stable keys. It preserves raw fields for source
// debugging.
func NormalizePackageIdentity(identity RawIdentity) (Identity, error) {
	return packageidentity.Normalize(identity)
}

// Normalize applies ecosystem-specific package identity rules and returns a
// stable package identity.
func Normalize(raw RawIdentity) (Identity, error) {
	return packageidentity.Normalize(raw)
}

// NormalizeEcosystem converts package-manager aliases into canonical
// ecosystem names.
func NormalizeEcosystem(value Ecosystem) Ecosystem {
	return packageidentity.NormalizeEcosystem(value)
}

// NormalizeRegistry normalizes a source registry host/path while preserving
// source-specific path casing.
func NormalizeRegistry(raw string) string {
	return packageidentity.NormalizeRegistry(raw)
}

// normalizeRegistry normalizes a source registry host/path while preserving
// source-specific path casing.
func normalizeRegistry(raw string) string {
	return packageidentity.NormalizeRegistry(raw)
}
