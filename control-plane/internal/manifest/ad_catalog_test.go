package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedADProbes = 55

func TestADCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetADCatalog()
	if len(catalog) != expectedADProbes {
		t.Fatalf("expected %d AD probes, got %d", expectedADProbes, len(catalog))
	}

	safeCount := 0
	canaryCount := 0
	for id, entry := range catalog {
		if !IsADProbe(id) {
			t.Errorf("expected IsADProbe(%s) to be true", id)
		}
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%s) to be true", id)
		}
		if entry.DomainFamily != "ad" {
			t.Errorf("probe %s expected domain_family 'ad', got %q", id, entry.DomainFamily)
		}
		if entry.ExecutionLayer != "native_c_probe" {
			t.Errorf("probe %s expected execution_layer 'native_c_probe', got %q", id, entry.ExecutionLayer)
		}
		if entry.Phase != "Phase23" {
			t.Errorf("probe %s expected phase 'Phase23', got %q", id, entry.Phase)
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

	if safeCount != 52 || canaryCount != 3 {
		t.Errorf("expected 52 safe_readonly and 3 controlled_canary_rollback AD probes, got %d and %d", safeCount, canaryCount)
	}
}

func TestADCatalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "ad_*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed globbing AD manifests: %v", err)
	}

	catalog := GetADCatalog()
	if len(matches) != len(catalog) {
		t.Fatalf("disk AD manifest count (%d) drifted from GetADCatalog() count (%d)", len(matches), len(catalog))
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
			t.Errorf("AD manifest %s expected schema_version 3.1, got %q", path, m.SchemaVersion)
		}
		seenOnDisk[m.Metadata.ID] = true
		entry, ok := catalog[m.Metadata.ID]
		if !ok {
			t.Errorf("disk manifest %s (%s) missing from ADCatalog", m.Metadata.ID, path)
			continue
		}
		if _, unifiedOK := GetCatalogTechnique(m.Metadata.ID); !unifiedOK {
			t.Errorf("AD probe %s missing from GetUnifiedCatalog()", m.Metadata.ID)
		}
		expectedTech := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			expectedTech = *m.MitreAttack.SubtechniqueID
		}
		if entry.TechniqueID != expectedTech {
			t.Errorf("AD %s technique mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TechniqueID, expectedTech)
		}
		if entry.Name != m.Metadata.Name {
			t.Errorf("AD %s name mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.Name, m.Metadata.Name)
		}
		if !strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) {
			t.Errorf("AD %s tactic mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TacticName, m.MitreAttack.Tactic)
		}
		if entry.SafetyTier != m.SafetyContract.SafetyTier {
			t.Errorf("AD %s safety_tier mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.SafetyTier, m.SafetyContract.SafetyTier)
		}
	}

	for id := range catalog {
		if !seenOnDisk[id] {
			t.Errorf("ADCatalog entry %s has no matching plugin.yaml manifest on disk", id)
		}
	}
}
