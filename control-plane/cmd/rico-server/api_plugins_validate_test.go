package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
)

func TestPluginAPI_ValidateParameters(t *testing.T) {
	reg := pluginengine.NewPluginRegistry()

	minVal := float64(1)
	maxVal := float64(100)
	m := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "plugin-test-params",
			Name:        "Test Params",
			Version:     "1.0.0",
			Category:    "Discovery",
			Author:      "Rico Core",
			Description: "Test param validation",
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
			Reversibility:   "read_only",
			ImpactLevel:     "low",
			RequiresNetwork: false,
		},
		Parameters: map[string]manifest.ParameterSchema{
			"max_count": {
				Type:        "integer",
				Description: "Max process count",
				Default:     50,
				Min:         &minVal,
				Max:         &maxVal,
			},
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"test_key"},
		},
	}

	if err := reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m,
		Dir:      "/tmp/fake",
		PyPath:   "/tmp/fake/plugin.py",
		YamlPath: "/tmp/fake/plugin.yaml",
		Checksum: "1111222233334444555566667777888811112222333344445555666677778888",
	}); err != nil {
		t.Fatalf("failed registering test plugin: %v", err)
	}

	api := NewPluginAPI(reg)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// 1. Valid params
	validBody := []byte(`{"parameters": {"max_count": 25}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/plugin-test-params/validate", bytes.NewReader(validBody))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", w.Code, w.Body.String())
	}

	var respOk ValidatePluginParametersResponse
	if err := json.NewDecoder(w.Body).Decode(&respOk); err != nil {
		t.Fatalf("failed decoding response: %v", err)
	}
	if !respOk.Valid {
		t.Fatalf("expected valid=true, got false")
	}

	// 2. Invalid params (exceeding max)
	invalidBody := []byte(`{"parameters": {"max_count": 500}}`)
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/plugin-test-params/validate", bytes.NewReader(invalidBody))
	wBad := httptest.NewRecorder()
	mux.ServeHTTP(wBad, reqBad)

	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request, got %d", wBad.Code)
	}

	var respBad ValidatePluginParametersResponse
	if err := json.NewDecoder(wBad.Body).Decode(&respBad); err != nil {
		t.Fatalf("failed decoding error response: %v", err)
	}
	if respBad.Valid {
		t.Fatalf("expected valid=false, got true")
	}
	if len(respBad.Violations) == 0 {
		t.Fatalf("expected validation violations listed")
	}
}
