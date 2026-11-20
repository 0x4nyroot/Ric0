package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppSecCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetAppSecCatalog()
	if len(catalog) != 360 {
		t.Fatalf("expected exactly 360 AppSec probes, got %d", len(catalog))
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
		if entry.Phase != "AppSec100" && entry.Phase != "AppSec200" && entry.Phase != "AppSec350" && entry.Phase != "AppSec360" {
			t.Errorf("probe %s expected phase AppSec100, AppSec200, AppSec350, or AppSec360, got %s", id, entry.Phase)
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
	if len(matches) != 360 {
		t.Fatalf("expected 360 AppSec plugin.yaml manifests on disk, got %d", len(matches))
	}

	catalog := GetAppSecCatalog()
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("failed reading manifest %s: %v", path, err)
		}
		m, err := ValidateYAML(data)
		if err != nil {
			t.Fatalf("manifest %s failed ValidateYAML: %v", path, err)
		}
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
}
