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
