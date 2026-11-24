package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	if _, ok := GetCatalogTechnique("plugin-appsec-001-waf_smuggling_clte"); !ok {
		t.Errorf("expected plugin-appsec-001-waf_smuggling_clte (AppSec100) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("plugin-appsec-100-open_redirect"); !ok {
		t.Errorf("expected plugin-appsec-100-open_redirect (AppSec100) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("plugin-appsec-101-saml_xsw_signature_wrapping"); !ok {
		t.Errorf("expected plugin-appsec-101-saml_xsw_signature_wrapping (AppSec200) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("plugin-appsec-200-jwt_public_key_as_hmac_secret"); !ok {
		t.Errorf("expected plugin-appsec-200-jwt_public_key_as_hmac_secret (AppSec200) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("plugin-appsec-201-http10_downgrade_hostless_smuggle"); !ok {
		t.Errorf("expected plugin-appsec-201-http10_downgrade_hostless_smuggle (AppSec350) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("plugin-appsec-350-api_deprecated_v0_shadow_route"); !ok {
		t.Errorf("expected plugin-appsec-350-api_deprecated_v0_shadow_route (AppSec350) in unified catalog")
	}
	if _, ok := GetCatalogTechnique("T1082"); !ok {
		t.Errorf("expected T1082 (Baseline) in unified catalog")
	}
	if Phase14ACatalog["T1543.001"].Name != "Launch Agent and User Daemon Persistence Audit Probe" {
		t.Errorf("unexpected Phase14A T1543.001 Name: %q", Phase14ACatalog["T1543.001"].Name)
	}
	for _, id := range []string{"T1082", "T1552.005", "T1046", "T1071.001", "T1190", "T1539", "T1557.002", "T1498.001", "T1003.006", "T1578.004", "T1484.001", "plugin-appsec-001-waf_smuggling_clte", "plugin-appsec-101-saml_xsw_signature_wrapping", "plugin-appsec-200-jwt_public_key_as_hmac_secret", "plugin-appsec-201-http10_downgrade_hostless_smuggle", "plugin-appsec-350-api_deprecated_v0_shadow_route"} {
		if !IsNativeCProbe(id) {
			t.Errorf("expected IsNativeCProbe(%q) == true", id)
		}
	}
	if IsNativeCProbe("T9999") {
		t.Errorf("expected unknown T9999 to return IsNativeCProbe == false")
	}
}

func assertBatchPreservedInUnified(t *testing.T, batchName string, batch map[string]MitreTechniqueCatalogEntry) {
	t.Helper()
	for techID, expected := range batch {
		got, ok := GetCatalogTechnique(techID)
		if !ok {
			t.Errorf("expected %s technique %s in UnifiedCatalog", batchName, techID)
			continue
		}
		if got.Phase != expected.Phase {
			t.Errorf("%s %s shadowed in UnifiedCatalog: got Phase %q, want %q", batchName, techID, got.Phase, expected.Phase)
		}
		if got.Name != expected.Name {
			t.Errorf("%s %s shadowed in UnifiedCatalog: got Name %q, want %q", batchName, techID, got.Name, expected.Name)
		}
		if !IsNativeCProbe(techID) {
			t.Errorf("expected IsNativeCProbe(%q) == true for %s", techID, batchName)
		}
	}
}

func TestBatch1Catalog_Registration(t *testing.T) {
	if len(Batch1Catalog) != 50 {
		t.Fatalf("expected exactly 50 Batch 1 techniques, got %d", len(Batch1Catalog))
	}
	for techID, entry := range Batch1Catalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.TacticName == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete catalog entry for Batch 1 technique %s", techID)
		}
		if entry.Phase != "Batch1" {
			t.Errorf("expected Phase 'Batch1' for technique %s, got %s", techID, entry.Phase)
		}
		if !IsBatch1Technique(techID) {
			t.Errorf("expected IsBatch1Technique(%s) to be true", techID)
		}
	}
	assertBatchPreservedInUnified(t, "Batch1", Batch1Catalog)
	if IsBatch1Technique("T9999") {
		t.Errorf("expected IsBatch1Technique(T9999) to be false")
	}
}

func TestBatch2Catalog_Registration(t *testing.T) {
	if len(Batch2Catalog) != 50 {
		t.Fatalf("expected exactly 50 Batch 2 techniques, got %d", len(Batch2Catalog))
	}
	for techID, entry := range Batch2Catalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.TacticName == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete catalog entry for Batch 2 technique %s", techID)
		}
		if entry.Phase != "Batch2" {
			t.Errorf("expected Phase 'Batch2' for technique %s, got %s", techID, entry.Phase)
		}
		if !IsBatch2Technique(techID) {
			t.Errorf("expected IsBatch2Technique(%s) to be true", techID)
		}
	}
	assertBatchPreservedInUnified(t, "Batch2", Batch2Catalog)
	if IsBatch2Technique("T9999") {
		t.Errorf("expected IsBatch2Technique(T9999) to be false")
	}
}

func TestBatch3Catalog_Registration(t *testing.T) {
	if len(Batch3Catalog) != 75 {
		t.Fatalf("expected exactly 75 Batch 3 techniques, got %d", len(Batch3Catalog))
	}
	for techID, entry := range Batch3Catalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.TacticName == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete catalog entry for Batch 3 technique %s", techID)
		}
		if entry.Phase != "Batch3" {
			t.Errorf("expected Phase 'Batch3' for technique %s, got %s", techID, entry.Phase)
		}
		if !IsBatch3Technique(techID) {
			t.Errorf("expected IsBatch3Technique(%s) to be true", techID)
		}
	}
	assertBatchPreservedInUnified(t, "Batch3", Batch3Catalog)
	if IsBatch3Technique("T9999") {
		t.Errorf("expected IsBatch3Technique(T9999) to be false")
	}
}

func TestBatch4Catalog_Registration(t *testing.T) {
	if len(Batch4Catalog) != 85 {
		t.Fatalf("expected exactly 85 Batch 4 techniques, got %d", len(Batch4Catalog))
	}
	for techID, entry := range Batch4Catalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.TacticName == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete catalog entry for Batch 4 technique %s", techID)
		}
		if entry.Phase != "Batch4" {
			t.Errorf("expected Phase 'Batch4' for technique %s, got %s", techID, entry.Phase)
		}
		if !IsBatch4Technique(techID) {
			t.Errorf("expected IsBatch4Technique(%s) to be true", techID)
		}
	}
	assertBatchPreservedInUnified(t, "Batch4", Batch4Catalog)
	if IsBatch4Technique("T9999") {
		t.Errorf("expected IsBatch4Technique(T9999) to be false")
	}
}

func TestBatch5Catalog_Registration(t *testing.T) {
	if len(Batch5Catalog) != 100 {
		t.Fatalf("expected exactly 100 Batch 5 techniques, got %d", len(Batch5Catalog))
	}
	for techID, entry := range Batch5Catalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.TacticName == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete catalog entry for Batch 5 technique %s", techID)
		}
		if entry.Phase != "Batch5" {
			t.Errorf("expected Phase 'Batch5' for technique %s, got %s", techID, entry.Phase)
		}
		if !IsBatch5Technique(techID) {
			t.Errorf("expected IsBatch5Technique(%s) to be true", techID)
		}
	}
	assertBatchPreservedInUnified(t, "Batch5", Batch5Catalog)
	if IsBatch5Technique("T9999") {
		t.Errorf("expected IsBatch5Technique(T9999) to be false")
	}
}

func TestBatch6Catalog_Registration(t *testing.T) {
	if len(Batch6Catalog) != 97 {
		t.Fatalf("expected exactly 97 Batch 6 techniques, got %d", len(Batch6Catalog))
	}
	for techID, entry := range Batch6Catalog {
		if techID != entry.TechniqueID {
			t.Errorf("mismatched key %s != %s", techID, entry.TechniqueID)
		}
		if entry.Tactic == "" || entry.TacticName == "" || entry.Name == "" || entry.Category == "" {
			t.Errorf("incomplete catalog entry for Batch 6 technique %s", techID)
		}
		if entry.Phase != "Batch6" {
			t.Errorf("expected Phase 'Batch6' for technique %s, got %s", techID, entry.Phase)
		}
		if !IsBatch6Technique(techID) {
			t.Errorf("expected IsBatch6Technique(%s) to be true", techID)
		}
	}
	assertBatchPreservedInUnified(t, "Batch6", Batch6Catalog)
	if IsBatch6Technique("T9999") {
		t.Errorf("expected IsBatch6Technique(T9999) to be false")
	}
	if CountNativeCProbes() != len(GetUnifiedCatalog()) {
		t.Errorf("expected 100%% native C coverage (%d), got %d", len(GetUnifiedCatalog()), CountNativeCProbes())
	}
}

func TestBatch5Catalog_ManifestSync(t *testing.T) {
	pattern := filepath.Join("..", "..", "..", "plugins", "*", "*", "plugin.yaml")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("failed to glob plugin manifests: %v", err)
	}
	if len(matches) < 475 {
		t.Fatalf("expected at least 475 plugin manifests on disk, got %d", len(matches))
	}

	byTech := make(map[string][]*Manifest, len(matches))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("failed reading manifest %s: %v", path, err)
		}
		m, err := ValidateYAML(data)
		if err != nil {
			t.Fatalf("manifest %s failed ValidateYAML: %v", path, err)
		}
		key := m.MitreAttack.TechniqueID
		if m.MitreAttack.SubtechniqueID != nil && *m.MitreAttack.SubtechniqueID != "" {
			key = *m.MitreAttack.SubtechniqueID
		}
		if key != "" {
			byTech[key] = append(byTech[key], m)
		}
	}

	for techID, entry := range Batch5Catalog {
		manifests, ok := byTech[techID]
		if !ok || len(manifests) == 0 {
			t.Errorf("Batch5Catalog technique %s missing plugin.yaml on disk", techID)
			continue
		}
		expectedRev := entry.DefaultReversibility
		if expectedRev == "auto_cleanup" {
			expectedRev = "full"
		}
		matched := false
		for _, m := range manifests {
			if entry.Name == m.Metadata.Name &&
				strings.EqualFold(entry.TacticName, m.MitreAttack.Tactic) &&
				expectedRev == m.SafetyContract.Reversibility {
				matched = true
				break
			}
		}
		if !matched {
			m := manifests[0]
			t.Errorf("Batch5 %s manifest mismatch: catalog=(name=%q, tactic=%q, rev=%q) vs yaml[0]=(id=%q, name=%q, tactic=%q, rev=%q)",
				techID, entry.Name, entry.TacticName, expectedRev,
				m.Metadata.ID, m.Metadata.Name, m.MitreAttack.Tactic, m.SafetyContract.Reversibility)
		}
	}
}
