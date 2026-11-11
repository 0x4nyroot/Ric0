package manifest

import "testing"

func TestAppSecCatalog_CountAndIntegrity(t *testing.T) {
	catalog := GetAppSecCatalog()
	if len(catalog) != 100 {
		t.Fatalf("expected exactly 100 AppSec probes, got %d", len(catalog))
	}

	for id, entry := range catalog {
		if !IsAppSecProbe(id) {
			t.Errorf("expected IsAppSecProbe(%s) to be true", id)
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
		if entry.Phase != "AppSec100" {
			t.Errorf("probe %s expected phase AppSec100, got %s", id, entry.Phase)
		}
		if entry.DefaultReversibility != "read_only" {
			t.Errorf("probe %s expected reversibility read_only, got %s", id, entry.DefaultReversibility)
		}
	}

	if IsAppSecProbe("plugin-non-existent") {
		t.Errorf("expected IsAppSecProbe(plugin-non-existent) to be false")
	}
}
