package manifest

import "testing"

func TestPhase14ACatalog_Registration(t *testing.T) {
	if len(Phase14ACatalog) != 25 {
		t.Fatalf("expected exactly 25 Phase 14A techniques, got %d", len(Phase14ACatalog))
	}

	for techID, entry := range Phase14ACatalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete entry for technique %s", techID)
		}
		if entry.Phase != "14A" {
			t.Errorf("expected phase 14A for technique %s, got %s", techID, entry.Phase)
		}
		if !IsPhase14ATechnique(techID) {
			t.Errorf("expected IsPhase14ATechnique(%s) to be true", techID)
		}
	}

	if IsPhase14ATechnique("T9999") {
		t.Errorf("expected IsPhase14ATechnique(T9999) to be false")
	}
}

func TestPhase14BCatalog_Registration(t *testing.T) {
	if len(Phase14BCatalog) != 25 {
		t.Fatalf("expected exactly 25 Phase 14B techniques, got %d", len(Phase14BCatalog))
	}

	for techID, entry := range Phase14BCatalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete entry for technique %s", techID)
		}
		if entry.Phase != "14B" {
			t.Errorf("expected phase 14B for technique %s, got %s", techID, entry.Phase)
		}
		if !IsPhase14BTechnique(techID) {
			t.Errorf("expected IsPhase14BTechnique(%s) to be true", techID)
		}
		if !IsPhase14Technique(techID) {
			t.Errorf("expected IsPhase14Technique(%s) to be true", techID)
		}
	}

	if IsPhase14BTechnique("T9999") {
		t.Errorf("expected IsPhase14BTechnique(T9999) to be false")
	}
}

func TestUnifiedCatalog_Registration(t *testing.T) {
	catalog := GetUnifiedCatalog()
	if len(catalog) < 300 {
		t.Fatalf("expected at least 300 techniques in unified catalog, got %d", len(catalog))
	}

	// Verify lookups across phases
	if _, ok := GetCatalogTechnique("T1548.003"); !ok {
		t.Errorf("expected T1548.003 (Phase 14A) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("T1059.001"); !ok {
		t.Errorf("expected T1059.001 (Phase 14B) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("T1574.002"); !ok {
		t.Errorf("expected T1574.002 (Phase 16) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("T1498.001"); !ok {
		t.Errorf("expected T1498.001 (Phase 17) in unified catalog")
	}
}
