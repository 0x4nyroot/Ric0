package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedClientProbes = 30

func TestClientCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetClientCatalog()
	if len(catalog) != expectedClientProbes {
		t.Fatalf("expected %d Client probes, got %d", expectedClientProbes, len(catalog))
	}

	sidecarCount := 0
	nativeCount := 0
	for id, entry := range catalog {
		if !IsClientProbe(id) {
			t.Errorf("expected IsClientProbe(%s) to be true", id)
		}
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%s) to be true", id)
		}
		if entry.DomainFamily != "client" {
			t.Errorf("probe %s expected domain_family 'client', got %q", id, entry.DomainFamily)
		}
		if entry.Phase != "Phase22" {
			t.Errorf("probe %s expected phase 'Phase22', got %q", id, entry.Phase)
		}
		if entry.SafetyTier != "safe_readonly" {
			t.Errorf("probe %s expected safety_tier 'safe_readonly', got %q", id, entry.SafetyTier)
		}
		switch entry.ExecutionLayer {
		case "cp_dom_sidecar":
			sidecarCount++
		case "native_c_probe":
			nativeCount++
		default:
			t.Errorf("probe %s has unexpected execution_layer %q", id, entry.ExecutionLayer)
		}
	}

	if sidecarCount != 20 || nativeCount != 10 {
		t.Errorf("expected 20 cp_dom_sidecar and 10 native_c_probe entries, got %d and %d", sidecarCount, nativeCount)
	}
}

func TestClientCatalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "client_*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed globbing Client manifests: %v", err)
	}

	catalog := GetClientCatalog()
	if len(matches) != len(catalog) {
		t.Fatalf("disk Client manifest count (%d) drifted from GetClientCatalog() count (%d)", len(matches), len(catalog))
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
			t.Errorf("Client manifest %s expected schema_version 3.1, got %q", path, m.SchemaVersion)
		}
		seenOnDisk[m.Metadata.ID] = true
		entry, ok := catalog[m.Metadata.ID]
		if !ok {
			t.Errorf("disk manifest %s (%s) missing from ClientCatalog", m.Metadata.ID, path)
			continue
		}
		if _, unifiedOK := GetCatalogTechnique(m.Metadata.ID); !unifiedOK {
			t.Errorf("Client probe %s missing from GetUnifiedCatalog()", m.Metadata.ID)
		}
		expectedTech := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			expectedTech = *m.MitreAttack.SubtechniqueID
		}
		if entry.TechniqueID != expectedTech {
			t.Errorf("Client %s technique mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TechniqueID, expectedTech)
		}
		if entry.Name != m.Metadata.Name {
			t.Errorf("Client %s name mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.Name, m.Metadata.Name)
		}
		if !strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) {
			t.Errorf("Client %s tactic mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TacticName, m.MitreAttack.Tactic)
		}
		if entry.ExecutionLayer != m.Metadata.ExecutionLayer {
			t.Errorf("Client %s execution_layer mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.ExecutionLayer, m.Metadata.ExecutionLayer)
		}
	}

	for id := range catalog {
		if !seenOnDisk[id] {
			t.Errorf("ClientCatalog entry %s has no matching plugin.yaml manifest on disk", id)
		}
	}
}
