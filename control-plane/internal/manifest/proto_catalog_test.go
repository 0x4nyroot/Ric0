package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedProtoProbes = 30

func TestProtoCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetProtoCatalog()
	if len(catalog) != expectedProtoProbes {
		t.Fatalf("expected %d Proto probes, got %d", expectedProtoProbes, len(catalog))
	}

	safeCount := 0
	canaryCount := 0
	for id, entry := range catalog {
		if !IsProtoProbe(id) {
			t.Errorf("expected IsProtoProbe(%s) to be true", id)
		}
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%s) to be true", id)
		}
		if entry.DomainFamily != "proto" {
			t.Errorf("probe %s expected domain_family 'proto', got %q", id, entry.DomainFamily)
		}
		if entry.ExecutionLayer != "native_c_probe" {
			t.Errorf("probe %s expected execution_layer 'native_c_probe', got %q", id, entry.ExecutionLayer)
		}
		if entry.Phase != "Phase26" {
			t.Errorf("probe %s expected phase 'Phase26', got %q", id, entry.Phase)
		}
		switch entry.SafetyTier {
		case "safe_readonly":
			safeCount++
		case "controlled_canary_rollback":
			canaryCount++
		default:
			t.Errorf("probe %s has unexpected safety_tier %q", id, entry.SafetyTier)
		}
	}

	if safeCount != 28 || canaryCount != 2 {
		t.Errorf("expected 28 safe_readonly and 2 controlled_canary_rollback Proto probes, got %d and %d", safeCount, canaryCount)
	}
}

func TestProtoCatalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "proto_*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed globbing Proto manifests: %v", err)
	}

	catalog := GetProtoCatalog()
	if len(matches) != len(catalog) {
		t.Fatalf("disk Proto manifest count (%d) drifted from GetProtoCatalog() count (%d)", len(matches), len(catalog))
	}

	seenOnDisk := make(map[string]bool, len(matches))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("failed reading manifest %s: %v", path, err)
		}
		m, err := ValidateYAML(data)
		if err != nil {
			t.Fatalf("manifest %s failed ValidateYAML: %v", path, err)
		}
		if m.SchemaVersion != SchemaVersionV31 {
			t.Errorf("Proto manifest %s expected schema_version 3.1, got %q", path, m.SchemaVersion)
		}
		seenOnDisk[m.Metadata.ID] = true
		entry, ok := catalog[m.Metadata.ID]
		if !ok {
			t.Errorf("disk manifest %s (%s) missing from ProtoCatalog", m.Metadata.ID, path)
			continue
		}
		if _, unifiedOK := GetCatalogTechnique(m.Metadata.ID); !unifiedOK {
			t.Errorf("Proto probe %s missing from GetUnifiedCatalog()", m.Metadata.ID)
		}
		expectedTech := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			expectedTech = *m.MitreAttack.SubtechniqueID
		}
		if entry.TechniqueID != expectedTech {
			t.Errorf("Proto %s technique mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TechniqueID, expectedTech)
		}
		if entry.Name != m.Metadata.Name {
			t.Errorf("Proto %s name mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.Name, m.Metadata.Name)
		}
		if !strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) {
			t.Errorf("Proto %s tactic mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TacticName, m.MitreAttack.Tactic)
		}
		if entry.SafetyTier != m.SafetyContract.SafetyTier {
			t.Errorf("Proto %s safety_tier mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.SafetyTier, m.SafetyContract.SafetyTier)
		}
	}

	for id := range catalog {
		if !seenOnDisk[id] {
			t.Errorf("ProtoCatalog entry %s has no matching plugin.yaml manifest on disk", id)
		}
	}
}
