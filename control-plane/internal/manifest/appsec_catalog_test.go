package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minAppSecProbesBaseline = 400

func TestAppSecCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetAppSecCatalog()
	if len(catalog) < minAppSecProbesBaseline {
		t.Fatalf("expected at least %d AppSec probes (baseline floor), got %d", minAppSecProbesBaseline, len(catalog))
	}

	for id, entry := range catalog {
		if !IsAppSecProbe(id) {
			t.Errorf("expected IsAppSecProbe(%s) to be true", id)
		}
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%s) to be true", id)
		}
		if entry.TechniqueID == "" {
			t.Errorf("probe %s missing technique_id", id)
		}
		if entry.Tactic == "" || entry.TacticName == "" {
			t.Errorf("probe %s missing tactic metadata", id)
		}
		if entry.Name == "" {
			t.Errorf("probe %s missing name", id)
		}
		if entry.Category == "" {
			t.Errorf("probe %s missing category", id)
		}
		if !strings.HasPrefix(entry.Phase, "AppSec") {
			t.Errorf("probe %s expected phase with prefix 'AppSec', got %q", id, entry.Phase)
		}
		if entry.DefaultReversibility != "read_only" {
			t.Errorf("probe %s expected reversibility read_only, got %s", id, entry.DefaultReversibility)
		}
	}

	if IsAppSecProbe("plugin-non-existent") {
		t.Errorf("expected IsAppSecProbe(plugin-non-existent) to be false")
	}
}

func TestAppSecCatalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "appsec_*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed globbing AppSec manifests: %v", err)
	}

	catalog := GetAppSecCatalog()
	if len(matches) < minAppSecProbesBaseline {
		t.Fatalf("expected at least %d AppSec plugin.yaml manifests on disk, got %d", minAppSecProbesBaseline, len(matches))
	}
	if len(matches) != len(catalog) {
		t.Fatalf("disk AppSec manifest count (%d) drifted from GetAppSecCatalog() count (%d)", len(matches), len(catalog))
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
		seenOnDisk[m.Metadata.ID] = true
		entry, ok := catalog[m.Metadata.ID]
		if !ok {
			t.Errorf("disk manifest %s (%s) missing from AppSecCatalog", m.Metadata.ID, path)
			continue
		}
		if _, unifiedOK := GetCatalogTechnique(m.Metadata.ID); !unifiedOK {
			t.Errorf("AppSec probe %s missing from GetUnifiedCatalog()", m.Metadata.ID)
		}
		expectedTech := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			expectedTech = *m.MitreAttack.SubtechniqueID
		}
		if entry.TechniqueID != expectedTech {
			t.Errorf("AppSec %s technique mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TechniqueID, expectedTech)
		}
		if entry.Name != m.Metadata.Name {
			t.Errorf("AppSec %s name mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.Name, m.Metadata.Name)
		}
		if !strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) {
			t.Errorf("AppSec %s tactic mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.TacticName, m.MitreAttack.Tactic)
		}
		if entry.DefaultReversibility != m.SafetyContract.Reversibility {
			t.Errorf("AppSec %s reversibility mismatch: catalog=%q yaml=%q", m.Metadata.ID, entry.DefaultReversibility, m.SafetyContract.Reversibility)
		}
	}

	for id := range catalog {
		if !seenOnDisk[id] {
			t.Errorf("AppSecCatalog entry %s has no matching plugin.yaml manifest on disk", id)
		}
	}
}
