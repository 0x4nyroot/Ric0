package orchestrator

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

// mockScopeRepo implements store.ScopeRepository for testing
type mockScopeRepo struct {
	scopes map[string]*store.Scope
}

func (m *mockScopeRepo) Create(ctx context.Context, s *store.Scope) (*store.Scope, error) {
	m.scopes[s.ID] = s
	return s, nil
}

func (m *mockScopeRepo) GetByID(ctx context.Context, id string) (*store.Scope, error) {
	s, ok := m.scopes[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return s, nil
}

func (m *mockScopeRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]store.Scope, error) {
	return nil, nil
}

func (m *mockScopeRepo) Delete(ctx context.Context, id string) error {
	delete(m.scopes, id)
	return nil
}

// mockValidationRunRepo implements store.ValidationRunRepository for orchestrator testing
type mockValidationRunRepo struct {
	mu     sync.Mutex
	runs   map[string]*store.ValidationRun
	states map[string]statemachine.State
	errors map[string]string
	seq    int
}

func newMockValidationRunRepo() *mockValidationRunRepo {
	return &mockValidationRunRepo{
		runs:   make(map[string]*store.ValidationRun),
		states: make(map[string]statemachine.State),
		errors: make(map[string]string),
	}
}

func (m *mockValidationRunRepo) Create(ctx context.Context, run *store.ValidationRun) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	id := fmt.Sprintf("run-%04d", m.seq)
	cp := *run
	cp.ID = id
	cp.CreatedAt = time.Now()
	m.runs[id] = &cp
	m.states[id] = run.CurrentState
	return &cp, nil
}

func (m *mockValidationRunRepo) GetByID(ctx context.Context, id string) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return r, nil
}

func (m *mockValidationRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[id]
	if !ok {
		return "", store.ErrNotFound
	}
	return st, nil
}

func (m *mockValidationRunRepo) GetByCampaignID(ctx context.Context, campaignID string) ([]store.ValidationRun, error) {
	return nil, nil
}

func (m *mockValidationRunRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	curr, ok := m.states[id]
	if !ok {
		return store.ErrNotFound
	}
	if curr != expectedState {
		return store.ErrStateConflict
	}
	m.states[id] = newState
	if r, ok := m.runs[id]; ok {
		r.CurrentState = newState
	}
	return nil
}

func (m *mockValidationRunRepo) SetCleanupVerified(ctx context.Context, id string, verified bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.runs[id]; ok {
		r.CleanupVerified = verified
	}
	return nil
}

func (m *mockValidationRunRepo) SetError(ctx context.Context, id string, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errors[id] = errMsg
	if r, ok := m.runs[id]; ok {
		r.ErrorMessage = &errMsg
	}
	return nil
}

func (m *mockValidationRunRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error {
	return nil
}

func (m *mockValidationRunRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.runs, id)
	delete(m.states, id)
	return nil
}

func setupTestOrchestrator(t *testing.T) (*Orchestrator, *mockScopeRepo, *mockValidationRunRepo) {
	scopeRepo := &mockScopeRepo{scopes: make(map[string]*store.Scope)}
	scopeRepo.scopes["scope-vlan-1"] = &store.Scope{
		ID:           "scope-vlan-1",
		AllowedCIDRs: []string{"192.168.1.0/24", "10.0.0.0/16"},
	}

	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	signer, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed to generate token signer: %v", err)
	}

	queue := jobqueue.NewPriorityJobQueue(100)
	runRepo := newMockValidationRunRepo()

	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     queue,
		RunRepo:      runRepo,
	})
	if err != nil {
		t.Fatalf("failed to initialize orchestrator: %v", err)
	}

	return orch, scopeRepo, runRepo
}

func TestOrchestrator_StartValidation_Success(t *testing.T) {
	ctx := context.Background()
	orch, _, runRepo := setupTestOrchestrator(t)

	req := StartValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-01",
		ScopeID:    "scope-vlan-1",
		TargetIP:   "192.168.1.50", // within 192.168.1.0/24
		PluginID:   "plugin-mitre-t1082",
		Priority:   jobqueue.PriorityHigh,
		Payload:    []byte("echo 'test'"),
		Timeout:    10 * time.Second,
	}

	res, err := orch.StartValidation(ctx, req)
	if err != nil {
		t.Fatalf("StartValidation failed on valid input: %v", err)
	}

	if res.RunID == "" {
		t.Fatal("expected non-empty run ID")
	}
	if res.CurrentState != statemachine.StateQueued {
		t.Fatalf("expected state QUEUED, got %s", res.CurrentState)
	}
	if res.SignedScopeToken == nil {
		t.Fatal("expected signed scope token to be generated")
	}

	// Verify in DB repo
	dbState := runRepo.states[res.RunID]
	if dbState != statemachine.StateQueued {
		t.Fatalf("expected DB state QUEUED, got %s", dbState)
	}

	// Verify job is present in queue
	job, found := orch.queue.Get(res.RunID)
	if !found || job.RunID != res.RunID {
		t.Fatal("expected validation job in priority queue")
	}
	if job.Priority != jobqueue.PriorityHigh {
		t.Fatalf("expected PriorityHigh, got %v", job.Priority)
	}
}

func TestOrchestrator_StartValidation_ScopeViolationFailClosed(t *testing.T) {
	ctx := context.Background()
	orch, _, runRepo := setupTestOrchestrator(t)

	req := StartValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-02",
		ScopeID:    "scope-vlan-1",
		TargetIP:   "172.16.1.1", // NOT in 192.168.1.0/24 or 10.0.0.0/16
		PluginID:   "plugin-mitre-t1082",
		Priority:   jobqueue.PriorityNormal,
	}

	res, err := orch.StartValidation(ctx, req)
	if err == nil {
		t.Fatal("expected scope violation error for out-of-scope IP")
	}
	if res != nil {
		t.Fatal("expected nil result on scope violation")
	}

	// Run record should exist in DB but transitioned to STATE_ABORTED
	if len(runRepo.runs) != 1 {
		t.Fatalf("expected 1 run in repo, got %d", len(runRepo.runs))
	}
	runID := "run-0001"
	if runRepo.states[runID] != statemachine.StateAborted {
		t.Fatalf("expected aborted state in DB, got %s", runRepo.states[runID])
	}

	// Queue must be completely empty (fail-closed!)
	if orch.queue.Len() != 0 {
		t.Fatalf("expected queue length 0, got %d", orch.queue.Len())
	}
}

func TestOrchestrator_AbortValidation(t *testing.T) {
	ctx := context.Background()
	orch, _, runRepo := setupTestOrchestrator(t)

	// Start a valid run
	res, err := orch.StartValidation(ctx, StartValidationRequest{
		CampaignID: "camp-01",
		TargetID:   "target-01",
		ScopeID:    "scope-vlan-1",
		TargetIP:   "192.168.1.25",
		PluginID:   "plugin-recon",
		Priority:   jobqueue.PriorityNormal,
	})
	if err != nil {
		t.Fatalf("StartValidation failed: %v", err)
	}

	// Queue should have 1 job
	if orch.queue.Len() != 1 {
		t.Fatalf("expected 1 queued job, got %d", orch.queue.Len())
	}

	// Emergency abort
	err = orch.AbortValidation(ctx, res.RunID, "operator emergency stop")
	if err != nil {
		t.Fatalf("AbortValidation failed: %v", err)
	}

	// Job should be removed from queue
	if orch.queue.Len() != 0 {
		t.Fatalf("expected queue to be empty after abort, got %d", orch.queue.Len())
	}

	// Run state in DB must be STATE_ABORTED
	if runRepo.states[res.RunID] != statemachine.StateAborted {
		t.Fatalf("expected aborted state in DB, got %s", runRepo.states[res.RunID])
	}
}

func TestOrchestrator_DependencyValidation(t *testing.T) {
	_, err := NewOrchestrator(OrchestratorConfig{})
	if err != ErrNilScopeService {
		t.Fatalf("expected ErrNilScopeService, got %v", err)
	}
}
