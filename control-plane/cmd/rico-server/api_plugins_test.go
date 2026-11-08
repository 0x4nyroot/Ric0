package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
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

func setupTestPipelineForAPI(t *testing.T) (*PluginAPI, *pluginengine.PluginRegistry, *orchestrator.PluginValidationPipeline, *http.ServeMux) {
	tempDir := t.TempDir()
	pyPath := filepath.Join(tempDir, "plugin.py")
	if err := os.WriteFile(pyPath, []byte("print('plugin-exec')"), 0600); err != nil {
		t.Fatalf("failed writing temp plugin py: %v", err)
	}
	yamlPath := filepath.Join(tempDir, "plugin.yaml")
	if err := os.WriteFile(yamlPath, []byte("id: plugin-test-pipeline"), 0600); err != nil {
		t.Fatalf("failed writing temp plugin yaml: %v", err)
	}

	reg := pluginengine.NewPluginRegistry()
	m := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "plugin-dispatch-test",
			Name:        "Dispatch Test",
			Version:     "1.0.0",
			Category:    "Discovery",
			Author:      "Rico Core",
			Description: "Test dispatch endpoint",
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
		Parameters: map[string]manifest.ParameterSchema{
			"target_dir": {
				Type:        "string",
				Required:    false,
				Default:     "/tmp",
				Description: "Directory to scan",
			},
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"scan_result"},
		},
	}

	if err := reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m,
		Dir:      tempDir,
		PyPath:   pyPath,
		YamlPath: yamlPath,
		Checksum: "1111222233334444555566667777888811112222333344445555666677778888",
	}); err != nil {
		t.Fatalf("failed registering test plugin: %v", err)
	}

	// Scope & Orchestrator dependencies
	scopeRepo := &mockAPIScopeRepo{
		scopes: map[string]*store.Scope{
			"valid-scope-1": {
				ID:             "valid-scope-1",
				AllowedCIDRs:   []string{"10.0.0.0/8"},
				BlacklistedIPs: []string{"10.0.0.99"},
				WindowStart:    time.Now().Add(-1 * time.Hour),
				WindowEnd:      time.Now().Add(1 * time.Hour),
			},
		},
	}
	gatekeeper := scope.NewGatekeeper()
	scopeSvc := scope.NewScopeService(scopeRepo, gatekeeper)

	signer, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed generating signer: %v", err)
	}

	queue := jobqueue.NewPriorityJobQueue(100)
	runRepo := newMockAPIRunRepo()

	_, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed generating master key: %v", err)
	}
	disp, _ := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		MasterPrivKey: priv,
	})

	orch, err := orchestrator.NewOrchestrator(orchestrator.OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     queue,
		RunRepo:      runRepo,
		Dispatcher:   disp,
	})
	if err != nil {
		t.Fatalf("failed initializing orchestrator: %v", err)
	}

	bundler := pluginengine.NewPluginBundler()
	tokenBinder, err := pluginengine.NewPluginTokenBinder(signer)
	if err != nil {
		t.Fatalf("failed creating token binder: %v", err)
	}

	pipeline, err := orchestrator.NewPluginValidationPipeline(orchestrator.PluginPipelineConfig{
		Registry:     reg,
		Bundler:      bundler,
		TokenBinder:  tokenBinder,
		Orchestrator: orch,
	})
	if err != nil {
		t.Fatalf("failed initializing pipeline: %v", err)
	}

	api := NewPluginAPI(reg, pipeline)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	return api, reg, pipeline, mux
}

func TestPluginAPI_DispatchPlugin_Success(t *testing.T) {
	_, _, _, mux := setupTestPipelineForAPI(t)

	reqBody := DispatchPluginRequest{
		CampaignID:     "c-100",
		TargetID:       "tgt-50",
		ScopeID:        "valid-scope-1",
		TargetIP:       "10.0.0.42",
		Priority:       jobqueue.PriorityHigh,
		Parameters:     map[string]interface{}{"target_dir": "/var/log"},
		TimeoutSeconds: 20,
	}

	bodyBytes, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/plugin-dispatch-test/dispatch", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", w.Code, w.Body.String())
	}

	var resp DispatchPluginResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed decoding json response: %v", err)
	}

	if resp.RunID == "" {
		t.Error("expected non-empty run_id")
	}
	if resp.PluginID != "plugin-dispatch-test" {
		t.Errorf("expected plugin_id 'plugin-dispatch-test', got '%s'", resp.PluginID)
	}
	if resp.CurrentState != statemachine.StateQueued {
		t.Errorf("expected current_state QUEUED, got '%s'", resp.CurrentState)
	}
	if len(resp.BundleSHA256) != 64 {
		t.Errorf("expected valid 64-char bundle SHA-256, got '%s'", resp.BundleSHA256)
	}
	if resp.SignedScopeToken == nil || resp.SignedScopeToken.SignatureHex == "" {
		t.Error("expected valid signed scope token in response")
	}
}

func TestPluginAPI_DispatchPlugin_ScopeViolation(t *testing.T) {
	_, _, _, mux := setupTestPipelineForAPI(t)

	// Target 192.168.1.1 is out of scope 10.0.0.0/8
	reqBody := DispatchPluginRequest{
		CampaignID: "c-100",
		TargetID:   "tgt-50",
		ScopeID:    "valid-scope-1",
		TargetIP:   "192.168.1.1",
		Priority:   jobqueue.PriorityNormal,
	}

	bodyBytes, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/plugin-dispatch-test/dispatch", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on scope violation, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPluginAPI_DispatchPlugin_NotFound(t *testing.T) {
	_, _, _, mux := setupTestPipelineForAPI(t)

	reqBody := DispatchPluginRequest{
		CampaignID: "c-100",
		TargetID:   "tgt-50",
		ScopeID:    "valid-scope-1",
		TargetIP:   "10.0.0.1",
	}

	bodyBytes, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/non-existent-plugin/dispatch", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found, got %d", w.Code)
	}
}

func TestPluginAPI_DispatchPlugin_PipelineNil(t *testing.T) {
	reg := setupTestPluginRegistry(t)
	api := NewPluginAPI(reg) // no pipeline
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	reqBody := DispatchPluginRequest{
		CampaignID: "c-100",
		TargetID:   "tgt-50",
		ScopeID:    "valid-scope-1",
		TargetIP:   "10.0.0.1",
	}

	bodyBytes, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugins/plugin-mitre-t1082-sysinfo/dispatch", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when pipeline is nil, got %d", w.Code)
	}
}
