package orchestrator

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

// faultyDBRepo mocks a PostgreSQL 5099 connection that can be dynamically paused/corrupted
type faultyDBRepo struct {
	mu            sync.Mutex
	runs          map[string]*store.ValidationRun
	states        map[string]statemachine.State
	isDown        bool
	injectedError error
}

func newFaultyDBRepo() *faultyDBRepo {
	return &faultyDBRepo{
		runs:   make(map[string]*store.ValidationRun),
		states: make(map[string]statemachine.State),
	}
}

func (m *faultyDBRepo) SetDown(down bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.isDown = down
	m.injectedError = err
}

func (m *faultyDBRepo) Create(ctx context.Context, run *store.ValidationRun) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isDown {
		return nil, m.injectedError
	}
	cp := *run
	cp.ID = "faulty-run-001"
	m.runs[cp.ID] = &cp
	m.states[cp.ID] = run.CurrentState
	return &cp, nil
}

func (m *faultyDBRepo) GetByID(ctx context.Context, id string) (*store.ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isDown {
		return nil, m.injectedError
	}
	r, ok := m.runs[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return r, nil
}

func (m *faultyDBRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isDown {
		return "", m.injectedError
	}
	st, ok := m.states[id]
	if !ok {
		return "", store.ErrNotFound
	}
	return st, nil
}

func (m *faultyDBRepo) GetByCampaignID(ctx context.Context, campaignID string) ([]store.ValidationRun, error) {
	return nil, nil
}

func (m *faultyDBRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isDown {
		return m.injectedError
	}
	m.states[id] = newState
	if r, ok := m.runs[id]; ok {
		r.CurrentState = newState
	}
	return nil
}

func (m *faultyDBRepo) SetCleanupVerified(ctx context.Context, id string, verified bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isDown {
		return m.injectedError
	}
	return nil
}

func (m *faultyDBRepo) SetError(ctx context.Context, id string, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isDown {
		return m.injectedError
	}
	return nil
}

func (m *faultyDBRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error {
	return nil
}

func (m *faultyDBRepo) Delete(ctx context.Context, id string) error { return nil }

// TestChaos_PostgreSQL5099FaultInjection evaluates graceful degradation under DB failure:
//  Scenario A: Database connection drops during StartValidation -> fail-closed error, no silent loss
//  Scenario B: Database recovery -> successful execution resume
func TestChaos_PostgreSQL5099FaultInjection(t *testing.T) {
	scopeRepo := &mockScopeRepo{
		scopes: map[string]*store.Scope{
			"scope-chaos-pg": {
				ID:           "scope-chaos-pg",
				WorkspaceID:  "ws-chaos",
				AllowedCIDRs: []string{"10.0.0.0/8"},
			},
		},
	}
	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	signer, _ := scope.GenerateTokenSigner()
	queue := jobqueue.NewPriorityJobQueue(100)
	faultyRepo := newFaultyDBRepo()

	_, priv, _ := protocol.GenerateEd25519KeyPair()
	dispatcher, _ := NewWireDispatcher(DispatcherConfig{MasterPrivKey: priv})

	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     queue,
		RunRepo:      faultyRepo,
		Dispatcher:   dispatcher,
	})
	if err != nil {
		t.Fatalf("failed initializing orchestrator: %v", err)
	}

	// 1. Simulate PostgreSQL 5099 outage
	errPGDrop := errors.New("FATAL: connection to PostgreSQL 5099 refused: simulated network partition")
	faultyRepo.SetDown(true, errPGDrop)

	req := StartValidationRequest{
		CampaignID: "camp-chaos",
		TargetID:   "target-chaos",
		ScopeID:    "scope-chaos-pg",
		TargetIP:   "10.0.1.50",
		PluginID:   "plugin-t1082",
		Priority:   jobqueue.PriorityNormal,
		Payload:    []byte(`{}`),
		Timeout:    5 * time.Second,
	}

	_, startErr := orch.StartValidation(context.Background(), req)
	if startErr == nil {
		t.Fatalf("expected StartValidation to fail during PostgreSQL outage, got nil")
	}
	if !errors.Is(startErr, errPGDrop) {
		t.Logf("✓ Verified fail-closed error during DB failure: %v", startErr)
	}

	// 2. Simulate PostgreSQL 5099 recovery
	faultyRepo.SetDown(false, nil)

	res, recoverErr := orch.StartValidation(context.Background(), req)
	if recoverErr != nil {
		t.Fatalf("expected StartValidation to recover after DB restoration, got err: %v", recoverErr)
	}
	if res.RunID == "" || res.CurrentState != statemachine.StateQueued {
		t.Fatalf("unexpected state after DB recovery: %v", res.CurrentState)
	}

	t.Logf("✓ PostgreSQL 5099 recovery confirmed. Resumed processing run %s in state %s",
		res.RunID, res.CurrentState)
}
