package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
)

func setupTestPluginRegistry(t *testing.T) *pluginengine.PluginRegistry {
	reg := pluginengine.NewPluginRegistry()

	m1 := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "plugin-mitre-t1082-sysinfo",
			Name:        "System Info",
			Version:     "1.2.0",
			Category:    "Discovery",
			Author:      "Rico Core",
			Description: "Sysinfo discovery",
		},
		MitreAttack: manifest.MitreAttack{
			Tactic:      "TA0007 - Discovery",
			TechniqueID: "T1082",
			Matrix:      "Enterprise",
		},
		Requirements: manifest.Requirements{
			TargetOS:           []string{"linux"},
			Architectures:      []string{"x86_64"},
			PrivilegesRequired: "user",
		},
		SafetyContract: manifest.SafetyContract{
			TimeoutSeconds:  15,
			Reversibility:   "full",
			ImpactLevel:     "low",
			RequiresNetwork: false,
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"uname_enumeration"},
		},
	}

	m2 := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "plugin-mitre-t1059-shell",
			Name:        "Unix Shell",
			Version:     "1.0.0",
			Category:    "Execution",
			Author:      "Rico Core",
			Description: "Unix shell execution",
		},
		MitreAttack: manifest.MitreAttack{
			Tactic:      "TA0002 - Execution",
			TechniqueID: "T1059.004",
			Matrix:      "Enterprise",
		},
		Requirements: manifest.Requirements{
			TargetOS:           []string{"linux"},
			Architectures:      []string{"x86_64"},
			PrivilegesRequired: "user",
		},
		SafetyContract: manifest.SafetyContract{
			TimeoutSeconds:  15,
			Reversibility:   "full",
			ImpactLevel:     "medium",
			RequiresNetwork: false,
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"shell_stdout"},
		},
	}

	if err := reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m1,
		Dir:      "/tmp/fake/t1082",
		PyPath:   "/tmp/fake/t1082/plugin.py",
		YamlPath: "/tmp/fake/t1082/plugin.yaml",
		Checksum: "1111222233334444555566667777888811112222333344445555666677778888",
	}); err != nil {
		t.Fatalf("failed registering m1: %v", err)
	}

	if err := reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m2,
		Dir:      "/tmp/fake/t1059",
		PyPath:   "/tmp/fake/t1059/plugin.py",
		YamlPath: "/tmp/fake/t1059/plugin.yaml",
		Checksum: "aaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccdddd",
	}); err != nil {
		t.Fatalf("failed registering m2: %v", err)
	}

	return reg
}

func TestPluginAPI_ListPlugins(t *testing.T) {
	reg := setupTestPluginRegistry(t)
	api := NewPluginAPI(reg)

	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// 1. List all
	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Code)
	}

	var resp ListPluginsResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed decoding json: %v", err)
	}
	if resp.Total != 2 {
		t.Fatalf("expected 2 plugins, got %d", resp.Total)
	}

	// 2. Filter by category=Execution
	reqFilter := httptest.NewRequest(http.MethodGet, "/api/v1/plugins?category=Execution", nil)
	wFilter := httptest.NewRecorder()
	mux.ServeHTTP(wFilter, reqFilter)

	var respFilter ListPluginsResponse
	if err := json.NewDecoder(wFilter.Body).Decode(&respFilter); err != nil {
		t.Fatalf("failed decoding filtered json: %v", err)
	}
	if respFilter.Total != 1 || respFilter.Plugins[0].ID != "plugin-mitre-t1059-shell" {
		t.Fatalf("expected 1 execution plugin, got %d", respFilter.Total)
	}
}

func TestPluginAPI_GetPlugin(t *testing.T) {
	reg := setupTestPluginRegistry(t)
	api := NewPluginAPI(reg)

	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// 1. Found
	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/plugin-mitre-t1082-sysinfo", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Code)
	}

	var detail PluginDetailResponse
	if err := json.NewDecoder(w.Body).Decode(&detail); err != nil {
		t.Fatalf("failed decoding json: %v", err)
	}
	if detail.ID != "plugin-mitre-t1082-sysinfo" || detail.MitreAttack.TechniqueID != "T1082" {
		t.Fatalf("unexpected detail response: %+v", detail)
	}

	// 2. Not Found
	reqNotFound := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/non-existent-plugin", nil)
	wNotFound := httptest.NewRecorder()
	mux.ServeHTTP(wNotFound, reqNotFound)

	if wNotFound.Code != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found, got %d", wNotFound.Code)
	}
}
