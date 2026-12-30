// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"
)

// ConfigError reports an invalid activation config. Its text names config keys
// only. It never carries a resolved secret, and it never quotes a configured
// value (an environment variable name included), because a credential pasted
// into a *_env key would otherwise reach the diagnostic log line.
type ConfigError struct {
	msg   string
	class string
}

// Error returns the bounded configuration failure text.
func (e ConfigError) Error() string { return e.msg }

// FailureClass returns the bounded status class for this rejection.
func (e ConfigError) FailureClass() string {
	if e.class != "" {
		return e.class
	}
	return FailureInvalidConfig
}

func configErrorf(format string, args ...any) error {
	return ConfigError{msg: fmt.Sprintf(format, args...)}
}

// Settings is the validated per-claim configuration.
type Settings struct {
	CollectorInstanceID string
	Targets             []FetchTarget
	DerivedTargets      DerivedTargetConfig
	Limits              ResourceUse
	HostGitHubAppToken  *HostGitHubAppToken
}

// HostGitHubAppToken carries the host-minted GitHub App installation token
// scoped to a single collector target. Its Token field must never be logged or
// emitted into errors, statuses, or facts.
type HostGitHubAppToken struct {
	Token   string
	ScopeID string
}

// activationConfig is the activation `config` map shape. The field names
// mirror the in-tree collector's per-target JSON.
type activationConfig struct {
	Targets            []targetJSON            `json:"targets"`
	Derive             derivedJSON             `json:"derive_from_owned_packages"`
	Limits             *limitsJSON             `json:"limits"`
	HostGitHubAppToken *hostGitHubAppTokenJSON `json:"host_github_app_token"`
}

type hostGitHubAppTokenJSON struct {
	Token   string `json:"token"`
	ScopeID string `json:"scope_id"`
}

type targetJSON struct {
	Provider       string   `json:"provider"`
	Ecosystem      string   `json:"ecosystem"`
	Registry       string   `json:"registry"`
	ScopeID        string   `json:"scope_id"`
	Namespace      string   `json:"namespace"`
	Packages       []string `json:"packages"`
	PackageLimit   int      `json:"package_limit"`
	VersionLimit   int      `json:"version_limit"`
	Visibility     string   `json:"visibility"`
	SourceURI      string   `json:"source_uri"`
	MetadataURL    string   `json:"metadata_url"`
	DocumentFormat string   `json:"document_format"`
	DiscoveryMode  string   `json:"discovery_mode"`
	Repository     string   `json:"repository"`
	CatalogURL     string   `json:"catalog_url"`
	APIURL         string   `json:"api_url"`
	OwnerType      string   `json:"owner_type"`
	AuthMode       string   `json:"auth_mode"`
	UsernameEnv    string   `json:"username_env"`
	PasswordEnv    string   `json:"password_env"`
	BearerTokenEnv string   `json:"bearer_token_env"`
}

type derivedJSON struct {
	Enabled      bool     `json:"enabled"`
	Ecosystems   []string `json:"ecosystems"`
	PackageLimit int      `json:"package_limit"`
	VersionLimit int      `json:"version_limit"`
}

type limitsJSON struct {
	MaxRecordsPerClaim      *int `json:"maxRecordsPerClaim"`
	MaxRecordsPerClaimSnake *int `json:"max_records_per_claim"`
	MaxPayloadBytes         *int `json:"maxPayloadBytes"`
	MaxPayloadBytesSnake    *int `json:"max_payload_bytes"`
	MaxResultBytes          *int `json:"maxResultBytes"`
	MaxResultBytesSnake     *int `json:"max_result_bytes"`
	ClaimTimeoutSeconds     *int `json:"claimTimeoutSeconds"`
	ClaimTimeoutSnake       *int `json:"claim_timeout_seconds"`
}

// ParseSettings validates the activation config for the claimed scope. getenv
// resolves the credential environment variables the config names. Unknown
// keys fail closed so a misspelled limit cannot be silently ignored.
func ParseSettings(raw map[string]any, instanceID string, getenv func(string) string) (Settings, error) {
	raw, _ = stripHostScopeCursor(raw, nil)
	var cfg activationConfig
	encoded, err := json.Marshal(raw)
	if err != nil {
		return Settings{}, configErrorf("package registry collector config is not JSON serializable")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Settings{}, configErrorf("decode package registry collector config: %s", stdio.DecodeReason(err))
	}
	limits, err := resolveLimitsConfig(cfg.Limits)
	if err != nil {
		return Settings{}, err
	}
	hostToken, err := parseHostGitHubAppToken(cfg.HostGitHubAppToken)
	if err != nil {
		return Settings{}, err
	}
	targets := make([]FetchTarget, 0, len(cfg.Targets))
	bases := make([]TargetConfig, 0, len(cfg.Targets))
	for i, target := range cfg.Targets {
		mapped, err := mapTarget(target, getenv)
		if err != nil {
			return Settings{}, ConfigError{msg: fmt.Sprintf("targets[%d]: %s", i, err.Error())}
		}
		targets = append(targets, mapped)
		bases = append(bases, mapped.Base)
	}
	collectorID := strings.TrimSpace(instanceID)
	if collectorID == "" {
		return Settings{}, configErrorf("collector instance id is required")
	}
	if len(targets) > 0 {
		validated, err := RuntimeConfig{
			CollectorInstanceID: collectorID,
			Targets:             bases,
		}.Validate()
		if err != nil {
			return Settings{}, configErrorf("invalid package registry target: %s", err.Error())
		}
		seen := map[string]struct{}{}
		for i, base := range validated.Targets {
			if _, dup := seen[base.ScopeID]; dup {
				return Settings{}, configErrorf("duplicate package registry target scope_id")
			}
			seen[base.ScopeID] = struct{}{}
			targets[i].Base = base
		}
	}
	derived, err := mapDerivedTargets(cfg.Derive)
	if err != nil {
		return Settings{}, err
	}
	if len(targets) == 0 && !derived.Enabled {
		return Settings{}, configErrorf("at least one package-registry target is required")
	}
	if hostToken != nil {
		matched := false
		for i := range targets {
			if targets[i].Base.ScopeID == hostToken.ScopeID {
				matched = true
				if strings.TrimSpace(targets[i].BearerToken) == "" {
					targets[i].BearerToken = hostToken.Token
				}
			}
		}
		if !matched && !derived.Enabled {
			return Settings{}, configErrorf("host_github_app_token scope_id does not match any configured target")
		}
	}
	return Settings{
		CollectorInstanceID: collectorID,
		Targets:             targets,
		DerivedTargets:      derived,
		Limits:              limits.withDefaults(),
		HostGitHubAppToken:  hostToken,
	}, nil
}

// stripHostScopeCursor removes the host-injected host_scope_cursor key from the
// activation config before strict decoding, so the key is tolerated and never
// reaches DisallowUnknownFields. ParseSettings applies it so a cursor in the
// config is always tolerated; Handler.HandleClaim reads the cursor itself
// before settings are parsed. A malformed or oversized cursor fails open to a
// normal full collection, never a terminal error; one bounded diagnostic line
// names a closed reason token (never the value) on log when log is non-nil. It
// returns the stripped config and the closed invalid reason, empty when the
// cursor was absent or well-formed.
func stripHostScopeCursor(raw map[string]any, log io.Writer) (map[string]any, string) {
	_, _, stripped, invalidReason := scopecursor.ExtractFromConfig(raw)
	if invalidReason != "" {
		LogCursorDecision(log, scopecursor.DecisionIgnoredInvalid, invalidReason)
	}
	return stripped, invalidReason
}

func resolveLimitsConfig(cfg *limitsJSON) (ResourceUse, error) {
	limits := DefaultResourceUse()
	if cfg == nil {
		return limits, nil
	}
	maxRecords, err := pickLimitValue(cfg.MaxRecordsPerClaim, cfg.MaxRecordsPerClaimSnake, "maxRecordsPerClaim")
	if err != nil {
		return ResourceUse{}, err
	}
	if maxRecords != nil {
		limits.MaxRecordsPerClaim = *maxRecords
	}
	maxPayload, err := pickLimitValue(cfg.MaxPayloadBytes, cfg.MaxPayloadBytesSnake, "maxPayloadBytes")
	if err != nil {
		return ResourceUse{}, err
	}
	if maxPayload != nil {
		limits.MaxPayloadBytes = *maxPayload
	}
	maxResult, err := pickLimitValue(cfg.MaxResultBytes, cfg.MaxResultBytesSnake, "maxResultBytes")
	if err != nil {
		return ResourceUse{}, err
	}
	if maxResult != nil {
		limits.MaxResultBytes = *maxResult
	}
	claimTimeout, err := pickLimitValue(cfg.ClaimTimeoutSeconds, cfg.ClaimTimeoutSnake, "claimTimeoutSeconds")
	if err != nil {
		return ResourceUse{}, err
	}
	if claimTimeout != nil {
		limits.ClaimTimeoutSeconds = *claimTimeout
	}
	if err := limits.validate(); err != nil {
		return ResourceUse{}, err
	}
	return limits, nil
}

func pickLimitValue(camel, snake *int, name string) (*int, error) {
	if camel != nil && snake != nil && *camel != *snake {
		return nil, configErrorf("conflicting camelCase and snake_case values for limits.%s", name)
	}
	if camel != nil {
		return camel, nil
	}
	return snake, nil
}

func parseHostGitHubAppToken(raw *hostGitHubAppTokenJSON) (*HostGitHubAppToken, error) {
	if raw == nil {
		return nil, nil
	}
	token := strings.TrimSpace(raw.Token)
	scopeID := strings.TrimSpace(raw.ScopeID)
	if token == "" {
		return nil, configErrorf("host_github_app_token token must not be blank")
	}
	if scopeID == "" {
		return nil, configErrorf("host_github_app_token scope_id must not be blank")
	}
	return &HostGitHubAppToken{
		Token:   token,
		ScopeID: scopeID,
	}, nil
}

func validateTargetAuthForClaim(target FetchTarget, hostToken *HostGitHubAppToken) error {
	if target.AuthMode != AuthModeHostMinted {
		return nil
	}
	if hostToken == nil || hostToken.ScopeID != target.Base.ScopeID || strings.TrimSpace(hostToken.Token) == "" {
		return configErrorf("target auth_mode host_minted requires matching host_github_app_token")
	}
	return nil
}

// mapTarget resolves one activation target, reading credentials from the
// environment variables the config names. Raw values never enter facts, logs,
// or statuses: only resolved values travel in the FetchTarget, and errors
// name keys, never values.
func mapTarget(target targetJSON, getenv func(string) string) (FetchTarget, error) {
	visibility := Visibility(strings.TrimSpace(target.Visibility))
	if visibility == "" {
		visibility = VisibilityUnknown
	}
	if !visibility.Valid() {
		return FetchTarget{}, configErrorf("unsupported visibility")
	}
	documentFormat := strings.TrimSpace(target.DocumentFormat)
	if documentFormat == "" {
		documentFormat = DocumentFormatNative
	}
	if documentFormat != DocumentFormatNative && documentFormat != DocumentFormatArtifactoryPackage {
		return FetchTarget{}, configErrorf("unsupported document_format")
	}
	discoveryMode := strings.TrimSpace(target.DiscoveryMode)
	if !isSupportedDiscoveryMode(discoveryMode) {
		return FetchTarget{}, configErrorf("unsupported discovery_mode")
	}
	authMode := strings.TrimSpace(target.AuthMode)
	if !isSupportedAuthMode(authMode) {
		return FetchTarget{}, configErrorf("unsupported auth_mode")
	}
	ecosystem := NormalizeEcosystem(Ecosystem(target.Ecosystem))
	if ecosystem == "" {
		if strings.TrimSpace(target.Ecosystem) == "" {
			return FetchTarget{}, configErrorf("ecosystem is required")
		}
		return FetchTarget{}, configErrorf("ecosystem is unsupported")
	}
	provider := strings.TrimSpace(target.Provider)
	if isGitHubPackagesDiscovery(discoveryMode, provider) && githubPackagesType(ecosystem) == "" {
		return FetchTarget{}, configErrorf("github_packages discovery does not support configured ecosystem")
	}
	metadataURL := strings.TrimRight(strings.TrimSpace(target.MetadataURL), "/")
	if (discoveryMode == "" || discoveryMode == DiscoveryModePackage) && metadataURL == "" && len(compactPackageList(target.Packages)) > 1 {
		return FetchTarget{}, configErrorf("native single-package target accepts at most one entry in packages")
	}
	apiURL := strings.TrimRight(strings.TrimSpace(firstNonBlank(target.APIURL, target.CatalogURL)), "/")
	registryURL := strings.TrimRight(strings.TrimSpace(target.Registry), "/")
	return FetchTarget{
		Base: TargetConfig{
			Provider:     provider,
			Ecosystem:    ecosystem,
			Registry:     registryURL,
			ScopeID:      strings.TrimSpace(target.ScopeID),
			Namespace:    strings.TrimSpace(target.Namespace),
			Packages:     target.Packages,
			PackageLimit: target.PackageLimit,
			VersionLimit: target.VersionLimit,
			Visibility:   visibility,
			SourceURI:    strings.TrimSpace(firstNonBlank(target.SourceURI, target.MetadataURL, apiURL)),
		},
		MetadataURL:    metadataURL,
		APIURL:         apiURL,
		RegistryURL:    registryURL,
		DocumentFormat: documentFormat,
		DiscoveryMode:  discoveryMode,
		Repository:     strings.TrimSpace(target.Repository),
		OwnerType:      strings.TrimSpace(strings.ToLower(target.OwnerType)),
		AuthMode:       authMode,
		Username:       getenv(strings.TrimSpace(target.UsernameEnv)),
		Password:       getenv(strings.TrimSpace(target.PasswordEnv)),
		BearerToken:    getenv(strings.TrimSpace(target.BearerTokenEnv)),
	}, nil
}

func isGitHubPackagesDiscovery(discoveryMode, provider string) bool {
	if discoveryMode == DiscoveryModeGitHubPackages {
		return true
	}
	if discoveryMode == DiscoveryModeCatalog {
		p := strings.ToLower(strings.TrimSpace(provider))
		return p == "github_packages" || p == "github"
	}
	return false
}

func isSupportedDiscoveryMode(mode string) bool {
	switch mode {
	case "",
		DiscoveryModePackage,
		DiscoveryModeCatalog,
		DiscoveryModeArtifactoryAQL,
		DiscoveryModeArtifactoryStorage,
		DiscoveryModeGitHubPackages:
		return true
	default:
		return false
	}
}

func isSupportedAuthMode(mode string) bool {
	switch mode {
	case "", "none", "env", "token_env", AuthModeHostMinted:
		return true
	default:
		return false
	}
}

// mapDerivedTargets resolves the derive-from-owned-packages block. A
// fail-closed activation config must not silently drop entries: any listed
// ecosystem that NormalizeEcosystem cannot map fails the claim as
// invalid_config instead of degrading to a disabled derived set.
func mapDerivedTargets(config derivedJSON) (DerivedTargetConfig, error) {
	if !config.Enabled {
		return DerivedTargetConfig{}, nil
	}
	ecosystems := make([]Ecosystem, 0, len(config.Ecosystems))
	for _, ecosystem := range config.Ecosystems {
		normalized := NormalizeEcosystem(Ecosystem(strings.TrimSpace(ecosystem)))
		if normalized == "" {
			return DerivedTargetConfig{}, configErrorf("derived ecosystems contain an unsupported ecosystem")
		}
		ecosystems = append(ecosystems, normalized)
	}
	return normalizeDerivedTargetConfig(DerivedTargetConfig{
		Enabled:      true,
		Ecosystems:   ecosystems,
		PackageLimit: config.PackageLimit,
		VersionLimit: config.VersionLimit,
	}), nil
}
