package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedK8sProbes = 40

func TestK8sCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetK8sCatalog()
	if len(catalog) != expectedK8sProbes {
		t.Fatalf("expected %d K8s probes, got %d", expectedK8sProbes, len(catalog))
	}

	safeCount := 0
	canaryCount := 0
	for id, entry := range catalog {
		if !IsK8sProbe(id) {
			t.Errorf("expected IsK8sProbe(%s) to be true", id)
		}
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%s) to be true", id)
		}
		if entry.DomainFamily != "k8s" {
			t.Errorf("probe %s expected domain_family 'k8s', got %q", id, entry.DomainFamily)
		}
		if entry.ExecutionLayer != "native_c_probe" {
			t.Errorf("probe %s expected execution_layer 'native_c_probe', got %q", id, entry.ExecutionLayer)
		}
		if entry.Phase != "Phase25" {
			t.Errorf("probe %s expected phase 'Phase25', got %q", id, entry.Phase)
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

	if safeCount != 34 || canaryCount != 6 {
		t.Errorf("expected 34 safe_readonly and 6 controlled_canary_rollback K8s probes, got %d and %d", safeCount, canaryCount)
	}
}

func TestK8sCatalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "k8s_*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed globbing K8s manifests: %v", err)
	}

	catalog := GetK8sCatalog()
	if len(matches) != len(catalog) {
		t.Fatalf("disk K8s manifest count (%d) drifted from GetK8sCatalog() count (%d)", len(matches), len(catalog))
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
			t.Errorf("K8s manifest %s expected schema_version 3.1, got %q", path, m.SchemaVersion)
		}
		seenOnDisk[m.Metadata.ID] = true
		entry, ok := catalog[m.Metadata.ID]
		if !ok {
			t.Errorf("disk manifest %s (%s) missing from K8sCatalog", m.Metadata.ID, path)
			continue
		}
		if _, unifiedOK := GetCatalogTechnique(m.Metadata.ID); !unifiedOK {
			t.Errorf("K8s probe %s missing from GetUnifiedCatalog()", m.Metadata.ID)
		}
		expectedTech := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			expectedTech = *m.MitreAttack.SubtechniqueID
		}
		if entry.TechniqueID != expectedTech {
			t.Errorf("K8s %s technique mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TechniqueID, expectedTech)
		}
		if entry.Name != m.Metadata.Name {
			t.Errorf("K8s %s name mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.Name, m.Metadata.Name)
		}
		if !strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) {
			t.Errorf("K8s %s tactic mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TacticName, m.MitreAttack.Tactic)
		}
		if entry.SafetyTier != m.SafetyContract.SafetyTier {
			t.Errorf("K8s %s safety_tier mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.SafetyTier, m.SafetyContract.SafetyTier)
		}
	}

	for id := range catalog {
		if !seenOnDisk[id] {
			t.Errorf("K8sCatalog entry %s has no matching plugin.yaml manifest on disk", id)
		}
	}
}
