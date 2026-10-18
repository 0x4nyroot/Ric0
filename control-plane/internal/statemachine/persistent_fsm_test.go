package statemachine_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

// mockValidationRunRepo implements statemachine.ValidationRunRepository for unit tests.
type mockValidationRunRepo struct {
	mu            sync.Mutex
	states        map[string]statemachine.State
	updateCalls   int
	updateStateFn func(ctx context.Context, id string, expectedState, newState statemachine.State) error
	getStateFn    func(ctx context.Context, id string) (statemachine.State, error)
}

func newMockValidationRunRepo() *mockValidationRunRepo {
	return &mockValidationRunRepo{
		states: make(map[string]statemachine.State),
	}
}

func (m *mockValidationRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.getStateFn != nil {
		return m.getStateFn(ctx, id)
	}
	st, ok := m.states[id]
	if !ok {
		return "", store.ErrNotFound
	}
	return st, nil
}

func (m *mockValidationRunRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateCalls++
	if m.updateStateFn != nil {
		return m.updateStateFn(ctx, id, expectedState, newState)
	}

	current, ok := m.states[id]
	if !ok {
		return store.ErrNotFound
	}
	if current != expectedState {
		return store.ErrStateConflict
	}
	m.states[id] = newState
	return nil
}

func TestPersistentFSM_Lifecycle_Success(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "11111111-2222-3333-4444-555555555555"
	repo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected initialization error: %v", err)
	}

	if pfsm.RunID() != runID {
		t.Errorf("expected run ID %s, got %s", runID, pfsm.RunID())
	}
	if pfsm.CurrentState() != statemachine.StatePending {
		t.Errorf("expected initial state %s, got %s", statemachine.StatePending, pfsm.CurrentState())
	}

	lifecycle := []statemachine.State{
		statemachine.StateScopeValidating,
		statemachine.StateQueued,
		statemachine.StateDispatched,
		statemachine.StateRunning,
		statemachine.StateEvidenceCollected,
		statemachine.StateCleanupOrdered,
		statemachine.StateCompleted,
	}

	for _, next := range lifecycle {
		if err := pfsm.TransitionTo(ctx, next); err != nil {
			t.Fatalf("failed transition to %s: %v", next, err)
		}
		if pfsm.CurrentState() != next {
			t.Fatalf("expected state %s, got %s", next, pfsm.CurrentState())
		}
		if repo.states[runID] != next {
			t.Fatalf("expected DB state %s, got %s", next, repo.states[runID])
		}
	}

	expectedHistory := append([]statemachine.State{statemachine.StatePending}, lifecycle...)
	history := pfsm.History()
	if len(history) != len(expectedHistory) {
		t.Fatalf("expected history length %d, got %d", len(expectedHistory), len(history))
	}
	for i, h := range history {
		if h != expectedHistory[i] {
			t.Errorf("history index %d: expected %s, got %s", i, expectedHistory[i], h)
		}
	}
}

func TestPersistentFSM_FastRejection_InvalidTransition(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "22222222-3333-4444-5555-666666666666"
	repo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected initialization error: %v", err)
	}

	// PENDING cannot jump directly to RUNNING
	err = pfsm.TransitionTo(ctx, statemachine.StateRunning)
	if err == nil {
		t.Fatal("expected error for invalid direct transition PENDING -> RUNNING, got nil")
	}

	if repo.updateCalls != 0 {
		t.Errorf("expected 0 DB update calls due to fast in-memory rejection, got %d", repo.updateCalls)
	}

	if pfsm.CurrentState() != statemachine.StatePending {
		t.Errorf("expected state to remain %s, got %s", statemachine.StatePending, pfsm.CurrentState())
	}
}

func TestPersistentFSM_TerminalState_Rejection(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "33333333-4444-5555-6666-777777777777"

	inner := statemachine.NewValidationFSM(runID)
	// Progress to terminal state
	_ = inner.TransitionTo(statemachine.StateScopeValidating)
	_ = inner.TransitionTo(statemachine.StateQueued)
	_ = inner.TransitionTo(statemachine.StateDispatched)
	_ = inner.TransitionTo(statemachine.StateRunning)
	_ = inner.TransitionTo(statemachine.StateEvidenceCollected)
	_ = inner.TransitionTo(statemachine.StateCleanupOrdered)
	_ = inner.TransitionTo(statemachine.StateCompleted)

	repo.states[runID] = statemachine.StateCompleted

	pfsm, err := statemachine.NewPersistentFSM(inner, repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Cannot transition out of completed
	err = pfsm.TransitionTo(ctx, statemachine.StateFailed)
	if err == nil {
		t.Fatal("expected error transitioning from terminal state, got nil")
	}

	if repo.updateCalls != 0 {
		t.Errorf("expected 0 DB calls on terminal state transition, got %d", repo.updateCalls)
	}
}

func TestPersistentFSM_DBStateConflict_Rollback(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "44444444-5555-6666-7777-888888888888"

	// Simulate drift: DB has STATE_QUEUED, while in-memory expects STATE_PENDING
	repo.states[runID] = statemachine.StateQueued

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
	if err == nil {
		t.Fatal("expected state conflict error, got nil")
	}
	if !errors.Is(err, store.ErrStateConflict) {
		t.Errorf("expected error wrapping ErrStateConflict, got: %v", err)
	}

	// In-memory state must remain unchanged at PENDING
	if pfsm.CurrentState() != statemachine.StatePending {
		t.Errorf("expected state to remain %s after DB error, got %s", statemachine.StatePending, pfsm.CurrentState())
	}
	if len(pfsm.History()) != 1 {
		t.Errorf("expected history length 1 after failed transition, got %d", len(pfsm.History()))
	}
}

func TestPersistentFSM_DBNotFound_Rollback(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "non-existent-run-id"

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
	if err == nil {
		t.Fatal("expected not found error, got nil")
	}
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected error wrapping ErrNotFound, got: %v", err)
	}

	if pfsm.CurrentState() != statemachine.StatePending {
		t.Errorf("expected state to remain %s, got %s", statemachine.StatePending, pfsm.CurrentState())
	}
}

func TestPersistentFSM_CrashRecovery_LoadPersistentFSM(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "55555555-6666-7777-8888-999999999999"

	// Simulate existing run recovered after server restart at STATE_RUNNING
	repo.states[runID] = statemachine.StateRunning

	pfsm, err := statemachine.LoadPersistentFSM(ctx, runID, repo)
	if err != nil {
		t.Fatalf("failed to load persistent FSM for recovery: %v", err)
	}

	if pfsm.CurrentState() != statemachine.StateRunning {
		t.Fatalf("expected recovered state %s, got %s", statemachine.StateRunning, pfsm.CurrentState())
	}

	// Progress recovered run from RUNNING -> CLEANUP_ORDERED -> COMPLETED
	if err := pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered); err != nil {
		t.Fatalf("failed transition to cleanup ordered: %v", err)
	}
	if err := pfsm.TransitionTo(ctx, statemachine.StateCompleted); err != nil {
		t.Fatalf("failed transition to completed: %v", err)
	}

	if pfsm.CurrentState() != statemachine.StateCompleted {
		t.Errorf("expected final state %s, got %s", statemachine.StateCompleted, pfsm.CurrentState())
	}
	if repo.states[runID] != statemachine.StateCompleted {
		t.Errorf("expected DB state %s, got %s", statemachine.StateCompleted, repo.states[runID])
	}
}

func TestPersistentFSM_SyncFromDB(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "66666666-7777-8888-9999-000000000000"
	repo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// External system updates the database directly to STATE_ABORTED
	repo.states[runID] = statemachine.StateAborted

	if err := pfsm.SyncFromDB(ctx); err != nil {
		t.Fatalf("failed to sync state from DB: %v", err)
	}

	if pfsm.CurrentState() != statemachine.StateAborted {
		t.Errorf("expected synchronized state %s, got %s", statemachine.StateAborted, pfsm.CurrentState())
	}
}

func TestPersistentFSM_Constructors_Validation(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	inner := statemachine.NewValidationFSM("test-run")

	// Nil FSM
	if _, err := statemachine.NewPersistentFSM(nil, repo); !errors.Is(err, statemachine.ErrNilFSM) {
		t.Errorf("expected ErrNilFSM, got: %v", err)
	}

	// Nil Repo
	if _, err := statemachine.NewPersistentFSM(inner, nil); !errors.Is(err, statemachine.ErrNilRepository) {
		t.Errorf("expected ErrNilRepository, got: %v", err)
	}

	// NewPersistentFSMForRun validations
	if _, err := statemachine.NewPersistentFSMForRun("", repo); !errors.Is(err, statemachine.ErrEmptyRunID) {
		t.Errorf("expected ErrEmptyRunID for empty run ID, got %v", err)
	}
	if _, err := statemachine.NewPersistentFSMForRun("test-run", nil); !errors.Is(err, statemachine.ErrNilRepository) {
		t.Errorf("expected ErrNilRepository, got: %v", err)
	}

	// LoadPersistentFSM validations
	if _, err := statemachine.LoadPersistentFSM(ctx, "", repo); !errors.Is(err, statemachine.ErrEmptyRunID) {
		t.Errorf("expected ErrEmptyRunID in LoadPersistentFSM, got %v", err)
	}
	if _, err := statemachine.LoadPersistentFSM(ctx, "test-run", nil); !errors.Is(err, statemachine.ErrNilRepository) {
		t.Errorf("expected ErrNilRepository in LoadPersistentFSM, got: %v", err)
	}
}

func TestPersistentFSM_ConcurrentTransitions(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "77777777-8888-9999-0000-111111111111"
	repo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var wg sync.WaitGroup
	workers := 10
	errChan := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each worker attempts a transition; exactly one should succeed in moving from PENDING
			err := pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
			if err != nil {
				errChan <- err
			}
		}()
	}

	wg.Wait()
	close(errChan)

	var errs []error
	for err := range errChan {
		errs = append(errs, err)
	}

	// Exactly 1 should succeed, workers - 1 should fail
	if len(errs) != workers-1 {
		t.Errorf("expected exactly %d transitions to fail and 1 to succeed, got %d failures", workers-1, len(errs))
	}
	if pfsm.CurrentState() != statemachine.StateScopeValidating {
		t.Errorf("expected state %s, got %s", statemachine.StateScopeValidating, pfsm.CurrentState())
	}
}

func TestPersistentFSM_WatchdogTimeout(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "watchdog-run-1"
	repo.states[runID] = statemachine.StateRunning

	pfsm, err := statemachine.LoadPersistentFSM(ctx, runID, repo)
	if err != nil {
		t.Fatalf("failed to load FSM: %v", err)
	}

	timeoutFired := make(chan string, 1)
	pfsm.StartWatchdog(ctx, 30*time.Millisecond, func(id string) {
		timeoutFired <- id
	})

	select {
	case id := <-timeoutFired:
		if id != runID {
			t.Fatalf("expected timeout for run %s, got %s", runID, id)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("watchdog timeout did not fire in time")
	}

	// Verify state advanced through STATE_TIMEOUT to STATE_CLEANUP_ORDERED
	if pfsm.CurrentState() != statemachine.StateCleanupOrdered {
		t.Fatalf("expected state %s after watchdog timeout, got %s", statemachine.StateCleanupOrdered, pfsm.CurrentState())
	}
	if repo.states[runID] != statemachine.StateCleanupOrdered {
		t.Fatalf("expected DB state %s, got %s", statemachine.StateCleanupOrdered, repo.states[runID])
	}
}

func TestPersistentFSM_WatchdogCancelledOnTransition(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "watchdog-run-cancel"
	repo.states[runID] = statemachine.StateRunning

	pfsm, err := statemachine.LoadPersistentFSM(ctx, runID, repo)
	if err != nil {
		t.Fatalf("failed to load FSM: %v", err)
	}

	timeoutFired := make(chan string, 1)
	pfsm.StartWatchdog(ctx, 100*time.Millisecond, func(id string) {
		timeoutFired <- id
	})

	// Normal task completion: transition to EVIDENCE_COLLECTED
	if err := pfsm.TransitionTo(ctx, statemachine.StateEvidenceCollected); err != nil {
		t.Fatalf("failed transition to evidence collected: %v", err)
	}

	// Watchdog should be cancelled
	select {
	case id := <-timeoutFired:
		t.Fatalf("watchdog fired unexpectedly for %s after transition", id)
	case <-time.After(150 * time.Millisecond):
		// Success: watchdog did not fire
	}

	if pfsm.CurrentState() != statemachine.StateEvidenceCollected {
		t.Fatalf("expected state %s, got %s", statemachine.StateEvidenceCollected, pfsm.CurrentState())
	}
}

func TestPersistentFSM_RecoverOrphanRuns(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()

	repo.states["run-running"] = statemachine.StateRunning
	repo.states["run-dispatched"] = statemachine.StateDispatched
	repo.states["run-pending"] = statemachine.StatePending
	repo.states["run-completed"] = statemachine.StateCompleted

	runIDs := []string{"run-running", "run-dispatched", "run-pending", "run-completed"}
	recovered, err := statemachine.RecoverOrphanRuns(ctx, repo, runIDs)
	if err != nil {
		t.Fatalf("RecoverOrphanRuns failed: %v", err)
	}

	if len(recovered) != 4 {
		t.Fatalf("expected 4 recovered FSMs, got %d", len(recovered))
	}

	// run-running should be advanced to STATE_CLEANUP_ORDERED
	if repo.states["run-running"] != statemachine.StateCleanupOrdered {
		t.Errorf("expected run-running state %s, got %s", statemachine.StateCleanupOrdered, repo.states["run-running"])
	}

	// run-dispatched should be advanced to STATE_CLEANUP_ORDERED
	if repo.states["run-dispatched"] != statemachine.StateCleanupOrdered {
		t.Errorf("expected run-dispatched state %s, got %s", statemachine.StateCleanupOrdered, repo.states["run-dispatched"])
	}

	// run-pending should be advanced to STATE_ABORTED
	if repo.states["run-pending"] != statemachine.StateAborted {
		t.Errorf("expected run-pending state %s, got %s", statemachine.StateAborted, repo.states["run-pending"])
	}

	// run-completed should remain unchanged
	if repo.states["run-completed"] != statemachine.StateCompleted {
		t.Errorf("expected run-completed state %s, got %s", statemachine.StateCompleted, repo.states["run-completed"])
	}
}

func TestPersistentFSM_TransitionWithContext_Guards(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "run-guard-test-1"
	repo.states[runID] = statemachine.StateScopeValidating

	pfsm, err := statemachine.LoadPersistentFSM(ctx, runID, repo)
	if err != nil {
		t.Fatalf("unexpected initialization error: %v", err)
	}

	// Transition to STATE_QUEUED without signed scope token -> should be rejected by GuardScopeValidated
	err = pfsm.TransitionWithContext(ctx, statemachine.TransitionContext{
		TargetState: statemachine.StateQueued,
	})
	if !errors.Is(err, statemachine.ErrScopeTokenRequired) {
		t.Fatalf("expected ErrScopeTokenRequired, got: %v", err)
	}

	// Transition with valid token -> should succeed
	err = pfsm.TransitionWithContext(ctx, statemachine.TransitionContext{
		TargetState:      statemachine.StateQueued,
		SignedScopeToken: []byte("ed25519-valid-token"),
	})
	if err != nil {
		t.Fatalf("expected valid token transition to succeed, got: %v", err)
	}
	if pfsm.CurrentState() != statemachine.StateQueued {
		t.Fatalf("expected state %s, got %s", statemachine.StateQueued, pfsm.CurrentState())
	}
}

func TestPersistentFSM_TerminalStateImmutable(t *testing.T) {
	ctx := context.Background()
	repo := newMockValidationRunRepo()
	runID := "run-terminal-test-1"
	repo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, repo)
	if err != nil {
		t.Fatalf("unexpected initialization error: %v", err)
	}

	// Advance to STATE_ABORTED
	if err := pfsm.TransitionTo(ctx, statemachine.StateAborted); err != nil {
		t.Fatalf("failed transition to aborted: %v", err)
	}

	// Attempting to transition out of terminal state must fail
	err = pfsm.TransitionTo(ctx, statemachine.StatePending)
	if err == nil {
		t.Fatal("expected error transitioning out of terminal state")
	}
}


