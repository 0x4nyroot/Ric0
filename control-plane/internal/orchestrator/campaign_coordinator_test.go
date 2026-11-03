package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/manifest"
	"github.com/rric00/control-plane/internal/pluginengine"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type mockCampaignRepo struct {
	campaigns map[string]*store.Campaign
}

func newMockCampaignRepo() *mockCampaignRepo {
	return &mockCampaignRepo{
		campaigns: make(map[string]*store.Campaign),
	}
}

func (m *mockCampaignRepo) Create(ctx context.Context, c *store.Campaign) (*store.Campaign, error) {
	if c.ID == "" {
		c.ID = "camp-" + time.Now().Format("150405.000000")
	}
	m.campaigns[c.ID] = c
	return c, nil
}

func (m *mockCampaignRepo) GetByID(ctx context.Context, id string) (*store.Campaign, error) {
	c, ok := m.campaigns[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return c, nil
}

func (m *mockCampaignRepo) GetByWorkspaceID(ctx context.Context, wid string) ([]store.Campaign, error) {
	var list []store.Campaign
	for _, c := range m.campaigns {
		if c.WorkspaceID == wid {
			list = append(list, *c)
		}
	}
	return list, nil
}

func (m *mockCampaignRepo) UpdateStatus(ctx context.Context, id string, s store.CampaignStatus) error {
	c, ok := m.campaigns[id]
	if !ok {
		return store.ErrNotFound
	}
	c.Status = s
	return nil
}

func (m *mockCampaignRepo) SetStarted(ctx context.Context, id string, t time.Time) error {
	c, ok := m.campaigns[id]
	if !ok {
		return store.ErrNotFound
	}
	c.StartedAt = &t
	return nil
}

func (m *mockCampaignRepo) SetFinished(ctx context.Context, id string, t time.Time) error {
	c, ok := m.campaigns[id]
	if !ok {
		return store.ErrNotFound
	}
	c.FinishedAt = &t
	return nil
}

func (m *mockCampaignRepo) Delete(ctx context.Context, id string) error {
	delete(m.campaigns, id)
	return nil
}

func setupTestCoordinator(t *testing.T) (*CampaignCoordinator, *mockCampaignRepo, *mockValidationRunRepo, *pluginengine.PluginRegistry) {
	tempDir := t.TempDir()
	pyPath := filepath.Join(tempDir, "plugin.py")
	_ = os.WriteFile(pyPath, []byte("print('coord-test')"), 0600)

	reg := pluginengine.NewPluginRegistry()

	m1 := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "p-mitre-t1082",
			Name:        "System Info",
			Version:     "1.0.0",
			Category:    "Discovery",
			Author:      "Rico Core",
			Description: "Sysinfo discovery",
		},
		MitreAttack: manifest.MitreAttack{
			Tactic:      "Discovery",
			TechniqueID: "T1082",
			Matrix:      "Enterprise",
		},
		Requirements: manifest.Requirements{
			TargetOS:      []string{"linux"},
			Architectures: []string{"x86_64"},
		},
		SafetyContract: manifest.SafetyContract{
			TimeoutSeconds: 10,
			Reversibility:  "read_only",
			ImpactLevel:    "low",
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"info"},
		},
	}

	m2 := &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          "p-mitre-t1057",
			Name:        "Process Discovery",
			Version:     "1.0.0",
			Category:    "Discovery",
			Author:      "Rico Core",
			Description: "Process discovery",
		},
		MitreAttack: manifest.MitreAttack{
			Tactic:      "Discovery",
			TechniqueID: "T1057",
			Matrix:      "Enterprise",
		},
		Requirements: manifest.Requirements{
			TargetOS:      []string{"linux"},
			Architectures: []string{"x86_64"},
		},
		SafetyContract: manifest.SafetyContract{
			TimeoutSeconds: 10,
			Reversibility:  "read_only",
			ImpactLevel:    "low",
		},
		Cleanup: manifest.Cleanup{
			Mandatory:  true,
			ActionType: "in_situ",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys: []string{"procs"},
		},
	}

	_ = reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m1,
		Dir:      tempDir,
		PyPath:   pyPath,
		Checksum: "1111222233334444555566667777888811112222333344445555666677778888",
	})
	_ = reg.Register(&pluginengine.RegisteredPlugin{
		Manifest: m2,
		Dir:      tempDir,
		PyPath:   pyPath,
		Checksum: "2222333344445555666677778888999922223333444455556666777788889999",
	})

	scopeRepo := &mockScopeRepo{
		scopes: map[string]*store.Scope{
			"valid-scope": {
				ID:             "valid-scope",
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
	runRepo := newMockValidationRunRepo()

	_, priv, _ := protocol.GenerateEd25519KeyPair()
	disp, _ := NewWireDispatcher(DispatcherConfig{
		MasterPrivKey: priv,
	})

	orch, err := NewOrchestrator(OrchestratorConfig{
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
	tokenBinder, _ := pluginengine.NewPluginTokenBinder(signer)

	pipeline, err := NewPluginValidationPipeline(PluginPipelineConfig{
		Registry:     reg,
		Bundler:      bundler,
		TokenBinder:  tokenBinder,
		Orchestrator: orch,
	})
	if err != nil {
		t.Fatalf("failed initializing pipeline: %v", err)
	}

	campRepo := newMockCampaignRepo()
	coordinator, err := NewCampaignCoordinator(CampaignCoordinatorConfig{
		Pipeline:     pipeline,
		CampaignRepo: campRepo,
		RunRepo:      runRepo,
		Registry:     reg,
	})
	if err != nil {
		t.Fatalf("failed initializing coordinator: %v", err)
	}

	return coordinator, campRepo, runRepo, reg
}

func TestCampaignCoordinator_ExecuteCampaign_Success(t *testing.T) {
	coord, campRepo, _, _ := setupTestCoordinator(t)
	ctx := context.Background()

	cfg := CampaignConfig{
		WorkspaceID:    "ws-test-1",
		Name:           "Q4 Perimeter Discovery",
		ScopeID:        "valid-scope",
		Tactic:         "Discovery",
		MaxConcurrency: 2,
		Targets: []CampaignTarget{
			{ID: "tgt-1", IP: "10.0.1.10"},
			{ID: "tgt-2", IP: "10.0.1.20"},
		},
	}

	report, err := coord.ExecuteCampaign(ctx, cfg)
	if err != nil {
		t.Fatalf("ExecuteCampaign failed: %v", err)
	}

	if report.CampaignID == "" {
		t.Error("expected non-empty campaign ID")
	}
	if report.Status != store.CampaignStatusCompleted {
		t.Errorf("expected COMPLETED status, got %s", report.Status)
	}
	if report.TotalRuns != 4 {
		t.Errorf("expected 4 total runs (2 targets * 2 plugins), got %d", report.TotalRuns)
	}
	if report.QueuedRuns != 4 {
		t.Errorf("expected 4 queued runs, got %d", report.QueuedRuns)
	}
	if report.ScopeViolations != 0 {
		t.Errorf("expected 0 scope violations, got %d", report.ScopeViolations)
	}
	if report.TacticCoverage["Discovery"] != 4 {
		t.Errorf("expected 4 discovery runs in tactic coverage, got %d", report.TacticCoverage["Discovery"])
	}

	// Verify persistence in repository
	saved, err := campRepo.GetByID(ctx, report.CampaignID)
	if err != nil {
		t.Fatalf("failed fetching saved campaign: %v", err)
	}
	if saved.Status != store.CampaignStatusCompleted {
		t.Errorf("expected saved campaign status COMPLETED, got %s", saved.Status)
	}
}

func TestCampaignCoordinator_ExecuteCampaign_ScopeViolation(t *testing.T) {
	coord, _, _, _ := setupTestCoordinator(t)
	ctx := context.Background()

	cfg := CampaignConfig{
		WorkspaceID:     "ws-test-1",
		Name:            "Fail-Closed Campaign",
		ScopeID:         "valid-scope",
		StopOnViolation: true,
		Targets: []CampaignTarget{
			{ID: "tgt-bad", IP: "192.168.1.100"}, // Out of 10.0.0.0/8
		},
		PluginIDs: []string{"p-mitre-t1082"},
	}

	report, err := coord.ExecuteCampaign(ctx, cfg)
	if err != nil {
		t.Fatalf("ExecuteCampaign failed: %v", err)
	}

	if report.Status != store.CampaignStatusAborted {
		t.Errorf("expected ABORTED status on scope violation, got %s", report.Status)
	}
	if report.ScopeViolations != 1 {
		t.Errorf("expected 1 scope violation, got %d", report.ScopeViolations)
	}
}

func TestCampaignCoordinator_GenerateMatrix(t *testing.T) {
	coord, _, runRepo, _ := setupTestCoordinator(t)
	ctx := context.Background()

	campID := "camp-matrix-test"
	_, _ = runRepo.Create(ctx, &store.ValidationRun{
		CampaignID:   campID,
		PluginID:     "p-mitre-t1082",
		CurrentState: statemachine.StateCompleted,
	})
	_, _ = runRepo.Create(ctx, &store.ValidationRun{
		CampaignID:   campID,
		PluginID:     "p-mitre-t1057",
		CurrentState: statemachine.StateCompleted,
	})

	matrix, err := coord.GenerateMatrix(ctx, campID)
	if err != nil {
		t.Fatalf("GenerateMatrix failed: %v", err)
	}

	if matrix.TotalTechniques != 2 {
		t.Errorf("expected 2 unique techniques, got %d", matrix.TotalTechniques)
	}
	if len(matrix.TacticsCovered["Discovery"]) != 2 {
		t.Errorf("expected 2 techniques under Discovery, got %d", len(matrix.TacticsCovered["Discovery"]))
	}
}

func TestCampaignCoordinator_InvalidInputs(t *testing.T) {
	coord, _, _, _ := setupTestCoordinator(t)
	ctx := context.Background()

	// Zero targets
	_, err := coord.ExecuteCampaign(ctx, CampaignConfig{
		ScopeID: "valid-scope",
		Targets: nil,
	})
	if err == nil {
		t.Error("expected error with zero targets")
	}

	// Missing scope ID
	_, err = coord.ExecuteCampaign(ctx, CampaignConfig{
		ScopeID: "",
		Targets: []CampaignTarget{{ID: "t1", IP: "10.0.0.1"}},
	})
	if err == nil {
		t.Error("expected error with missing scope ID")
	}
}
