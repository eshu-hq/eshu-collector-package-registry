// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// componentManifest is the subset of manifest.yaml this repository asserts.
type componentManifest struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		ID      string `yaml:"id"`
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
	} `yaml:"metadata"`
	Spec struct {
		CompatibleCore string   `yaml:"compatibleCore"`
		ComponentType  string   `yaml:"componentType"`
		CollectorKinds []string `yaml:"collectorKinds"`
		Runtime        struct {
			SDKProtocol string `yaml:"sdkProtocol"`
			Adapter     string `yaml:"adapter"`
		} `yaml:"runtime"`
		Artifacts []struct {
			Platform string `yaml:"platform"`
			Image    string `yaml:"image"`
		} `yaml:"artifacts"`
		EmittedFacts []struct {
			Kind             string   `yaml:"kind"`
			PayloadSchemaRef string   `yaml:"payloadSchemaRef"`
			SchemaVersions   []string `yaml:"schemaVersions"`
			SourceConfidence []string `yaml:"sourceConfidence"`
		} `yaml:"emittedFacts"`
		ConsumerContracts struct {
			Reducer struct {
				Phases []string `yaml:"phases"`
			} `yaml:"reducer"`
		} `yaml:"consumerContracts"`
		Telemetry struct {
			MetricsPrefix string `yaml:"metricsPrefix"`
		} `yaml:"telemetry"`
	} `yaml:"spec"`
}

func loadManifest(t *testing.T) componentManifest {
	t.Helper()
	raw, err := os.ReadFile(repoFile(t, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest componentManifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("manifest.yaml: %v", err)
	}
	return manifest
}

var digestPattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

const reducerConsumerPhase = "package_source_correlation"

// TestManifestDeclaresNineKinds proves the component manifest matches the
// collector contract: the id, the SDK protocol, one digest-pinned
// artifact, the reducer consumer contract, and exactly the nine
// package_registry.* kinds at 1.0.0 reported.
func TestManifestDeclaresNineKinds(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if strings.TrimSpace(manifest.APIVersion) == "" || strings.TrimSpace(manifest.Kind) == "" {
		t.Fatal("manifest missing apiVersion/kind")
	}
	if manifest.Metadata.ID != ComponentID {
		t.Fatalf("manifest id = %q, want %q", manifest.Metadata.ID, ComponentID)
	}
	if manifest.Metadata.Version == "" {
		t.Fatal("manifest missing metadata version")
	}
	if manifest.Spec.Runtime.SDKProtocol != "collector-sdk/v1alpha1" {
		t.Fatalf("sdkProtocol = %q, want collector-sdk/v1alpha1", manifest.Spec.Runtime.SDKProtocol)
	}
	if len(manifest.Spec.CollectorKinds) != 1 || manifest.Spec.CollectorKinds[0] != CollectorKind {
		t.Fatalf("collectorKinds = %v, want [%s]", manifest.Spec.CollectorKinds, CollectorKind)
	}
	if len(manifest.Spec.Artifacts) == 0 {
		t.Fatal("manifest declares no artifacts")
	}
	for _, artifact := range manifest.Spec.Artifacts {
		if !digestPattern.MatchString(artifact.Image) {
			t.Fatalf("artifact image %q is not digest-pinned with @sha256:[0-9a-f]{64}", artifact.Image)
		}
		if strings.HasSuffix(artifact.Image, "@sha256:"+strings.Repeat("0", 64)) {
			t.Fatalf("artifact image %q must not use the all-zero placeholder digest", artifact.Image)
		}
		if strings.Contains(artifact.Image, ":latest") {
			t.Fatalf("artifact image %q uses a mutable tag", artifact.Image)
		}
	}
	declared := map[string][]string{}
	for _, family := range manifest.Spec.EmittedFacts {
		declared[family.Kind] = family.SchemaVersions
		if len(family.SourceConfidence) != 1 || family.SourceConfidence[0] != "reported" {
			t.Fatalf("kind %q confidence=%v, want [reported]", family.Kind, family.SourceConfidence)
		}
	}
	want := map[string][]string{}
	for _, kind := range FactKinds() {
		want[kind] = []string{SchemaVersion}
	}
	if !reflect.DeepEqual(declared, want) {
		t.Fatalf("manifest kinds = %v, contract kinds = %v", declared, want)
	}
	if got := manifest.Spec.ConsumerContracts.Reducer.Phases; !reflect.DeepEqual(got, []string{reducerConsumerPhase}) {
		t.Fatalf("consumerContracts.reducer.phases = %v, want [%s]", got, reducerConsumerPhase)
	}
}

// TestManifestDeclaresMetricsPrefix guards that the manifest declares the
// exact prefix every live instrument records under, relayed to the host in
// Result.Telemetry via BootstrapCollector, and that the manifest version
// matches the Version constant BootstrapCollector reports.
func TestManifestDeclaresMetricsPrefix(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if manifest.Spec.Telemetry.MetricsPrefix != MetricsPrefix {
		t.Fatalf("metricsPrefix = %q, want %q", manifest.Spec.Telemetry.MetricsPrefix, MetricsPrefix)
	}
	if manifest.Metadata.Version != Version {
		t.Fatalf("manifest version = %q, want Version %q", manifest.Metadata.Version, Version)
	}
}

// TestEmbeddedManifestMatchesFile proves the binary ships the checked-in
// root manifest: seed writes ManifestYAML, so a drift between the embed
// and the file would seed stale activation metadata.
func TestEmbeddedManifestMatchesFile(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(repoFile(t, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(ManifestYAML) != string(raw) {
		t.Fatal("embedded manifest differs from manifest.yaml")
	}
}
