package statemachine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	// ErrNilFSM is returned when an operation is attempted with an uninitialized in-memory FSM.
	ErrNilFSM = errors.New("validation FSM cannot be nil")

	// ErrNilRepository is returned when an operation requires a database repository that is nil.
	ErrNilRepository = errors.New("validation run repository cannot be nil")

	// ErrEmptyRunID is returned when an empty run ID is provided.
	ErrEmptyRunID = errors.New("run ID cannot be empty")

	// ErrInvalidStateForTimeout is returned when triggering timeout on a run not in STATE_RUNNING.
	ErrInvalidStateForTimeout = errors.New("cannot trigger timeout: FSM is not in STATE_RUNNING")
)

// ValidationRunRepository defines the persistence contract required by PersistentFSM.
// Any store implementing UpdateState and GetState (such as store.ValidationRunRepository)
// satisfies this interface automatically without circular dependencies.
type ValidationRunRepository interface {
	UpdateState(ctx context.Context, id string, expectedState, newState State) error
	GetState(ctx context.Context, id string) (State, error)
}

// PersistentFSM wraps an in-memory ValidationFSM and synchronizes state transitions
// to PostgreSQL via ValidationRunRepository with row-level pessimistic locking (SELECT FOR UPDATE).
// It maintains dual consistency: fast in-memory validation and ACID durability,
// with built-in watchdog timer and crash recovery capabilities.
type PersistentFSM struct {
	mu             sync.RWMutex
	inner          *ValidationFSM
	repo           ValidationRunRepository
	enforcer       *GuardEnforcer
	watchdogMu     sync.Mutex
	watchdogTimer  *time.Timer
	watchdogCancel context.CancelFunc
}

// NewPersistentFSM wraps an existing ValidationFSM with database persistence.
func NewPersistentFSM(inner *ValidationFSM, repo ValidationRunRepository) (*PersistentFSM, error) {
	if inner == nil {
		return nil, ErrNilFSM
	}
	if repo == nil {
		return nil, ErrNilRepository
	}

	return &PersistentFSM{
		inner:    inner,
		repo:     repo,
		enforcer: NewGuardEnforcer(),
	}, nil
}

// NewPersistentFSMForRun initializes a new PersistentFSM starting at STATE_PENDING for a given run ID.
func NewPersistentFSMForRun(runID string, repo ValidationRunRepository) (*PersistentFSM, error) {
	if runID == "" {
		return nil, ErrEmptyRunID
	}
	if repo == nil {
		return nil, ErrNilRepository
	}

	return NewPersistentFSM(NewValidationFSM(runID), repo)
}

// LoadPersistentFSM reconstructs a PersistentFSM instance by loading the validation run's
// current state from PostgreSQL, enabling crash recovery from whatever state was last persisted.
func LoadPersistentFSM(ctx context.Context, runID string, repo ValidationRunRepository) (*PersistentFSM, error) {
	if runID == "" {
		return nil, ErrEmptyRunID
	}
	if repo == nil {
		return nil, ErrNilRepository
	}

	state, err := repo.GetState(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("failed to load validation run for FSM recovery: %w", err)
	}

	inner := &ValidationFSM{
		runID:        runID,
		currentState: state,
		history:      []State{state},
	}

	return NewPersistentFSM(inner, repo)
}

// RunID returns the run ID managed by this state machine.
func (p *PersistentFSM) RunID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.inner.runID
}

// CurrentState returns the current in-memory state.
func (p *PersistentFSM) CurrentState() State {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.inner.CurrentState()
}

// History returns a copy of the state transition history.
func (p *PersistentFSM) History() []State {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.inner.History()
}

// Inner returns the underlying in-memory ValidationFSM.
func (p *PersistentFSM) Inner() *ValidationFSM {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.inner
}

// Repo returns the underlying validation run repository.
func (p *PersistentFSM) Repo() ValidationRunRepository {
	return p.repo
}

// SetEnforcer configures a custom GuardEnforcer.
func (p *PersistentFSM) SetEnforcer(e *GuardEnforcer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.enforcer = e
}

// SyncFromDB queries PostgreSQL for the latest state and aligns the in-memory state,
// useful for synchronizing state after external updates or process recovery.
func (p *PersistentFSM) SyncFromDB(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	state, err := p.repo.GetState(ctx, p.inner.runID)
	if err != nil {
		return fmt.Errorf("failed to sync state from database: %w", err)
	}

	p.inner.mu.Lock()
	defer p.inner.mu.Unlock()

	if p.inner.currentState != state {
		p.inner.currentState = state
		p.inner.history = append(p.inner.history, state)
	}

	return nil
}

// TransitionTo executes a synchronized state transition.
// Following Section 3.1 of Phase 2 architecture:
// 1. Fast in-memory validation of transition rules (fast rejection).
// 2. Row-level pessimistic lock (SELECT FOR UPDATE) and state update in PostgreSQL.
// TransitionWithContext executes a state transition with explicit TransitionContext,
// evaluating all configured invariant guards with the GuardEnforcer before persisting.
func (p *PersistentFSM) TransitionWithContext(ctx context.Context, tc TransitionContext) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	current := p.inner.CurrentState()
	tc.RunID = p.inner.runID
	tc.CurrentState = current

	// 1. Fast in-memory guard evaluation
	if p.enforcer != nil {
		if err := p.enforcer.Enforce(ctx, tc); err != nil {
			return err
		}
	} else if !IsValidTransition(current, tc.TargetState) {
		return fmt.Errorf("FSM_INVALID_TRANSITION: cannot transition from %s to %s for run %s",
			current, tc.TargetState, p.inner.runID)
	}

	// 2. Synchronize state to PostgreSQL with pessimistic row lock (SELECT FOR UPDATE)
	if err := p.repo.UpdateState(ctx, p.inner.runID, current, tc.TargetState); err != nil {
		return fmt.Errorf("persistent transition failed: %w", err)
	}

	// 3. DB transaction succeeded; update in-memory state and history
	if err := p.inner.TransitionTo(tc.TargetState); err != nil {
		return fmt.Errorf("in-memory transition sync failed: %w", err)
	}

	// If transitioning away from STATE_RUNNING, cancel any running watchdog timer
	if current == StateRunning && tc.TargetState != StateRunning {
		p.CancelWatchdog()
	}

	return nil
}

// TransitionTo executes a synchronized state transition.
// Following Section 3.1 of Phase 2 architecture:
// 1. Fast in-memory validation of transition rules (fast rejection).
// 2. Row-level pessimistic lock (SELECT FOR UPDATE) and state update in PostgreSQL.
// 3. Upon successful DB transaction, update in-memory state and history.
// If the DB transaction fails (due to state drift, lock timeout, or DB error),
// the in-memory state remains completely unchanged.
func (p *PersistentFSM) TransitionTo(ctx context.Context, next State) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	current := p.inner.CurrentState()

	// 1. Fast in-memory rejection before touching the database
	if !IsValidTransition(current, next) {
		return fmt.Errorf("FSM_INVALID_TRANSITION: cannot transition from %s to %s for run %s",
			current, next, p.inner.runID)
	}

	// Terminal states immutability guard (fail-closed)
	tc := TransitionContext{
		RunID:        p.inner.runID,
		CurrentState: current,
		TargetState:  next,
	}
	if err := GuardTerminal(ctx, tc); err != nil {
		return err
	}

	// 2. Synchronize state to PostgreSQL with pessimistic row lock (SELECT FOR UPDATE)
	if err := p.repo.UpdateState(ctx, p.inner.runID, current, next); err != nil {
		return fmt.Errorf("persistent transition failed: %w", err)
	}

	// 3. DB transaction succeeded; update in-memory state and history
	if err := p.inner.TransitionTo(next); err != nil {
		return fmt.Errorf("in-memory transition sync failed: %w", err)
	}

	// If transitioning away from STATE_RUNNING, cancel any running watchdog timer
	if current == StateRunning && next != StateRunning {
		p.CancelWatchdog()
	}

	return nil
}

// StartWatchdog arms a timer for a task in STATE_RUNNING.
// If the task remains in STATE_RUNNING beyond the timeout duration, the watchdog automatically
// executes the timeout transition sequence: STATE_RUNNING -> STATE_TIMEOUT -> STATE_CLEANUP_ORDERED,
// ensuring the target machine is never left with lingering execution residue.
func (p *PersistentFSM) StartWatchdog(ctx context.Context, timeout time.Duration, onTimeout func(runID string)) {
	p.watchdogMu.Lock()
	defer p.watchdogMu.Unlock()

	p.cancelWatchdogInternal()

	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	watchCtx, cancel := context.WithCancel(ctx)
	p.watchdogCancel = cancel

	p.watchdogTimer = time.AfterFunc(timeout, func() {
		select {
		case <-watchCtx.Done():
			return
		default:
		}

		_ = p.TriggerTimeout(context.Background())

		if onTimeout != nil {
			onTimeout(p.RunID())
		}
	})
}

// CancelWatchdog stops and disarms any active watchdog timer.
func (p *PersistentFSM) CancelWatchdog() {
	p.watchdogMu.Lock()
	defer p.watchdogMu.Unlock()
	p.cancelWatchdogInternal()
}

func (p *PersistentFSM) cancelWatchdogInternal() {
	if p.watchdogTimer != nil {
		p.watchdogTimer.Stop()
		p.watchdogTimer = nil
	}
	if p.watchdogCancel != nil {
		p.watchdogCancel()
		p.watchdogCancel = nil
	}
}

// TriggerTimeout executes the atomic two-step watchdog transition:
// STATE_RUNNING -> STATE_TIMEOUT -> STATE_CLEANUP_ORDERED.
// Uses row-level locking via repository UpdateState.
func (p *PersistentFSM) TriggerTimeout(ctx context.Context) error {
	p.mu.Lock()
	current := p.inner.CurrentState()
	p.mu.Unlock()

	if current != StateRunning {
		return ErrInvalidStateForTimeout
	}

	// Step 1: STATE_RUNNING -> STATE_TIMEOUT
	if err := p.TransitionTo(ctx, StateTimeout); err != nil {
		return fmt.Errorf("watchdog failed transitioning to timeout: %w", err)
	}

	// Step 2: STATE_TIMEOUT -> STATE_CLEANUP_ORDERED (enforces cleanup order)
	if err := p.TransitionTo(ctx, StateCleanupOrdered); err != nil {
		return fmt.Errorf("watchdog failed transitioning to cleanup ordered: %w", err)
	}

	return nil
}

// RecoverOrphanRuns scans provided run IDs after an unexpected crash or server restart.
// Any run stranded in an active, non-terminal state is transitioned to safe terminal/recovery states:
// - STATE_RUNNING / STATE_DISPATCHED -> STATE_TIMEOUT -> STATE_CLEANUP_ORDERED
// - STATE_PENDING / STATE_SCOPE_VALIDATING / STATE_QUEUED -> STATE_ABORTED
// - STATE_EVIDENCE_COLLECTED -> STATE_CLEANUP_ORDERED
// Already terminal runs (COMPLETED, FAILED, ABORTED) are left untouched.
func RecoverOrphanRuns(ctx context.Context, repo ValidationRunRepository, runIDs []string) ([]*PersistentFSM, error) {
	if repo == nil {
		return nil, ErrNilRepository
	}

	var recovered []*PersistentFSM

	for _, runID := range runIDs {
		if runID == "" {
			continue
		}

		pfsm, err := LoadPersistentFSM(ctx, runID, repo)
		if err != nil {
			return nil, fmt.Errorf("failed to recover run %s: %w", runID, err)
		}

		state := pfsm.CurrentState()
		switch state {
		case StateRunning, StateDispatched:
			// Runner may have terminated or host crashed: advance to TIMEOUT -> CLEANUP_ORDERED
			if state == StateDispatched {
				_ = pfsm.TransitionTo(ctx, StateTimeout)
				_ = pfsm.TransitionTo(ctx, StateCleanupOrdered)
			} else {
				_ = pfsm.TriggerTimeout(ctx)
			}
		case StateEvidenceCollected:
			_ = pfsm.TransitionTo(ctx, StateCleanupOrdered)
		case StatePending, StateScopeValidating, StateQueued:
			_ = pfsm.TransitionTo(ctx, StateAborted)
		case StateCleanupOrdered, StateTimeout, StateError:
			// Cleanup was ordered or in error; advance to failed if orphaned
			_ = pfsm.TransitionTo(ctx, StateFailed)
		case StateCompleted, StateFailed, StateAborted:
			// Terminal states remain unchanged
		}

		recovered = append(recovered, pfsm)
	}

	return recovered, nil
}
