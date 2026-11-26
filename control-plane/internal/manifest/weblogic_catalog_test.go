package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedWebLogicProbes = 60

func TestWebLogicCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetWebLogicCatalog()
	if len(catalog) != expectedWebLogicProbes {
		t.Fatalf("expected %d WebLogic probes, got %d", expectedWebLogicProbes, len(catalog))
	}

	safeCount := 0
	canaryCount := 0
	for id, entry := range catalog {
		if !IsWebLogicProbe(id) {
			t.Errorf("expected IsWebLogicProbe(%s) to be true", id)
		}
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%s) to be true", id)
		}
		if entry.DomainFamily != "weblogic" {
			t.Errorf("probe %s expected domain_family 'weblogic', got %q", id, entry.DomainFamily)
		}
		if entry.ExecutionLayer != "native_c_probe" {
			t.Errorf("probe %s expected execution_layer 'native_c_probe', got %q", id, entry.ExecutionLayer)
		}
		if entry.Phase != "Phase21" {
			t.Errorf("probe %s expected phase 'Phase21', got %q", id, entry.Phase)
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

	if safeCount != 35 || canaryCount != 25 {
		t.Errorf("expected 35 safe_readonly and 25 controlled_canary_rollback probes, got %d and %d", safeCount, canaryCount)
	}
}

func TestWebLogicCatalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "weblogic_*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed globbing WebLogic manifests: %v", err)
	}

	catalog := GetWebLogicCatalog()
	if len(matches) != len(catalog) {
		t.Fatalf("disk WebLogic manifest count (%d) drifted from GetWebLogicCatalog() count (%d)", len(matches), len(catalog))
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
			t.Errorf("WebLogic manifest %s expected schema_version 3.1, got %q", path, m.SchemaVersion)
		}
		seenOnDisk[m.Metadata.ID] = true
		entry, ok := catalog[m.Metadata.ID]
		if !ok {
			t.Errorf("disk manifest %s (%s) missing from WebLogicCatalog", m.Metadata.ID, path)
			continue
		}
		if _, unifiedOK := GetCatalogTechnique(m.Metadata.ID); !unifiedOK {
			t.Errorf("WebLogic probe %s missing from GetUnifiedCatalog()", m.Metadata.ID)
		}
		expectedTech := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			expectedTech = *m.MitreAttack.SubtechniqueID
		}
		if entry.TechniqueID != expectedTech {
			t.Errorf("WebLogic %s technique mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TechniqueID, expectedTech)
		}
		if entry.Name != m.Metadata.Name {
			t.Errorf("WebLogic %s name mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.Name, m.Metadata.Name)
		}
		if !strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) {
			t.Errorf("WebLogic %s tactic mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TacticName, m.MitreAttack.Tactic)
		}
		if entry.SafetyTier != m.SafetyContract.SafetyTier {
			t.Errorf("WebLogic %s safety_tier mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.SafetyTier, m.SafetyContract.SafetyTier)
		}
	}

	for id := range catalog {
		if !seenOnDisk[id] {
			t.Errorf("WebLogicCatalog entry %s has no matching plugin.yaml manifest on disk", id)
		}
	}
}
