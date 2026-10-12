package statemachine

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

var (
	// ErrNilFSM is returned when an operation is attempted with an uninitialized in-memory FSM.
	ErrNilFSM = errors.New("validation FSM cannot be nil")

	// ErrNilRepository is returned when an operation requires a database repository that is nil.
	ErrNilRepository = errors.New("validation run repository cannot be nil")

	// ErrEmptyRunID is returned when an empty run ID is provided.
	ErrEmptyRunID = errors.New("run ID cannot be empty")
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
// It maintains dual consistency: fast in-memory validation and ACID durability.
type PersistentFSM struct {
	mu    sync.RWMutex
	inner *ValidationFSM
	repo  ValidationRunRepository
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
		inner: inner,
		repo:  repo,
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

	// 2. Synchronize state to PostgreSQL with pessimistic row lock (SELECT FOR UPDATE)
	if err := p.repo.UpdateState(ctx, p.inner.runID, current, next); err != nil {
		return fmt.Errorf("persistent transition failed: %w", err)
	}

	// 3. DB transaction succeeded; update in-memory state and history
	if err := p.inner.TransitionTo(next); err != nil {
		return fmt.Errorf("in-memory transition sync failed: %w", err)
	}

	return nil
}
