package statemachine

import (
	"testing"
)

func TestValidationFSM_FullLifecycle(t *testing.T) {
	fsm := NewValidationFSM("run-test-01")

	// PENDING -> SCOPE_VALIDATING -> QUEUED -> DISPATCHED -> RUNNING
	if err := fsm.TransitionTo(StateScopeValidating); err != nil {
		t.Fatalf("failed: %v", err)
	}
	if err := fsm.TransitionTo(StateQueued); err != nil {
		t.Fatalf("failed: %v", err)
	}
	if err := fsm.TransitionTo(StateDispatched); err != nil {
		t.Fatalf("failed: %v", err)
	}
	if err := fsm.TransitionTo(StateRunning); err != nil {
		t.Fatalf("failed: %v", err)
	}

	// Invariant Test: Cannot skip cleanup and jump to COMPLETED
	if err := fsm.TransitionTo(StateCompleted); err == nil {
		t.Fatalf("FSM invariant violated: allowed direct transition from RUNNING to COMPLETED without cleanup")
	}

	// Collect evidence -> Cleanup -> Completed
	if err := fsm.TransitionTo(StateEvidenceCollected); err != nil {
		t.Fatalf("failed: %v", err)
	}
	if err := fsm.TransitionTo(StateCleanupOrdered); err != nil {
		t.Fatalf("failed: %v", err)
	}
	if err := fsm.TransitionTo(StateCompleted); err != nil {
		t.Fatalf("failed: %v", err)
	}

	// Terminal state cannot transition
	if err := fsm.TransitionTo(StatePending); err == nil {
		t.Fatalf("allowed transition from terminal state COMPLETED")
	}
}
