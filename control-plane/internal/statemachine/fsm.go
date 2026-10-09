package statemachine

import (
	"fmt"
	"sync"
)

type State string

const (
	StatePending            State = "STATE_PENDING"
	StateScopeValidating    State = "STATE_SCOPE_VALIDATING"
	StateQueued             State = "STATE_QUEUED"
	StateDispatched         State = "STATE_DISPATCHED"
	StateRunning            State = "STATE_RUNNING"
	StateEvidenceCollected  State = "STATE_EVIDENCE_COLLECTED"
	StateTimeout            State = "STATE_TIMEOUT"
	StateError              State = "STATE_ERROR"
	StateCleanupOrdered     State = "STATE_CLEANUP_ORDERED"
	StateCompleted          State = "STATE_COMPLETED"
	StateFailed             State = "STATE_FAILED"
	StateAborted            State = "STATE_ABORTED"
)

type ValidationFSM struct {
	mu           sync.RWMutex
	runID        string
	currentState State
	history      []State
}

func NewValidationFSM(runID string) *ValidationFSM {
	return &ValidationFSM{
		runID:        runID,
		currentState: StatePending,
		history:      []State{StatePending},
	}
}

func (f *ValidationFSM) CurrentState() State {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.currentState
}

func (f *ValidationFSM) TransitionTo(next State) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	valid := false

	switch f.currentState {
	case StatePending:
		valid = (next == StateScopeValidating || next == StateAborted)
	case StateScopeValidating:
		valid = (next == StateQueued || next == StateAborted)
	case StateQueued:
		valid = (next == StateDispatched || next == StateAborted)
	case StateDispatched:
		valid = (next == StateRunning || next == StateError || next == StateTimeout || next == StateAborted)
	case StateRunning:
		// Invariant: Running CANNOT directly complete; must produce evidence, error or timeout
		valid = (next == StateEvidenceCollected || next == StateTimeout || next == StateError || next == StateCleanupOrdered)
	case StateEvidenceCollected:
		// Invariant: Must transition to cleanup before completing
		valid = (next == StateCleanupOrdered)
	case StateTimeout, StateError:
		// Emergency cleanup must be ordered
		valid = (next == StateCleanupOrdered)
	case StateCleanupOrdered:
		valid = (next == StateCompleted || next == StateFailed)
	case StateCompleted, StateFailed, StateAborted:
		// Terminal states cannot transition
		valid = false
	}

	if !valid {
		return fmt.Errorf("FSM_INVALID_TRANSITION: cannot transition from %s to %s for run %s",
			f.currentState, next, f.runID)
	}

	f.currentState = next
	f.history = append(f.history, next)
	return nil
}

func (f *ValidationFSM) History() []State {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cp := make([]State, len(f.history))
	copy(cp, f.history)
	return cp
}
