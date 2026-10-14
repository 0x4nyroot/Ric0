package statemachine

import (
	"context"
	"errors"
	"testing"
)

func TestGuardScopeValidated(t *testing.T) {
	ctx := context.Background()

	// Missing scope token when transitioning to STATE_QUEUED
	tcInvalid := TransitionContext{
		RunID:            "run-1",
		CurrentState:     StateScopeValidating,
		TargetState:      StateQueued,
		SignedScopeToken: nil,
	}
	err := GuardScopeValidated(ctx, tcInvalid)
	if !errors.Is(err, ErrScopeTokenRequired) {
		t.Fatalf("expected ErrScopeTokenRequired, got: %v", err)
	}

	// Valid scope token present
	tcValid := TransitionContext{
		RunID:            "run-1",
		CurrentState:     StateScopeValidating,
		TargetState:      StateQueued,
		SignedScopeToken: []byte("signed-token-bytes"),
	}
	if err := GuardScopeValidated(ctx, tcValid); err != nil {
		t.Fatalf("expected valid scope token to pass, got: %v", err)
	}
}

func TestGuardDispatched(t *testing.T) {
	ctx := context.Background()

	// Missing session ID when transitioning to STATE_DISPATCHED
	tcNoSession := TransitionContext{
		RunID:        "run-1",
		CurrentState: StateQueued,
		TargetState:  StateDispatched,
		SessionID:    "",
	}
	err := GuardDispatched(ctx, tcNoSession)
	if !errors.Is(err, ErrSessionRequired) {
		t.Fatalf("expected ErrSessionRequired, got: %v", err)
	}

	// Active session present
	tcWithSession := TransitionContext{
		RunID:        "run-1",
		CurrentState: StateQueued,
		TargetState:  StateDispatched,
		SessionID:    "session-tcp-9001",
	}
	if err := GuardDispatched(ctx, tcWithSession); err != nil {
		t.Fatalf("expected valid session transition to pass, got: %v", err)
	}
}

func TestGuardCleanupMandatory(t *testing.T) {
	ctx := context.Background()

	// Direct completion from STATE_RUNNING
	tcDirectFromRunning := TransitionContext{
		RunID:        "run-1",
		CurrentState: StateRunning,
		TargetState:  StateCompleted,
	}
	err := GuardCleanupMandatory(ctx, tcDirectFromRunning)
	if !errors.Is(err, ErrCleanupRequired) {
		t.Fatalf("expected ErrCleanupRequired for jump from RUNNING to COMPLETED, got: %v", err)
	}

	// Direct completion from STATE_EVIDENCE_COLLECTED
	tcDirectFromEvidence := TransitionContext{
		RunID:        "run-1",
		CurrentState: StateEvidenceCollected,
		TargetState:  StateCompleted,
	}
	err = GuardCleanupMandatory(ctx, tcDirectFromEvidence)
	if !errors.Is(err, ErrCleanupRequired) {
		t.Fatalf("expected ErrCleanupRequired for jump from EVIDENCE_COLLECTED to COMPLETED, got: %v", err)
	}

	// Cleanup ordered but not verified yet
	tcCleanupUnverified := TransitionContext{
		RunID:           "run-1",
		CurrentState:    StateCleanupOrdered,
		TargetState:     StateCompleted,
		CleanupVerified: false,
	}
	err = GuardCleanupMandatory(ctx, tcCleanupUnverified)
	if !errors.Is(err, ErrCleanupRequired) {
		t.Fatalf("expected ErrCleanupRequired for unverified cleanup, got: %v", err)
	}

	// Cleanup ordered and verified -> ALLOWED
	tcCleanupVerified := TransitionContext{
		RunID:           "run-1",
		CurrentState:    StateCleanupOrdered,
		TargetState:     StateCompleted,
		CleanupVerified: true,
	}
	if err := GuardCleanupMandatory(ctx, tcCleanupVerified); err != nil {
		t.Fatalf("expected verified cleanup completion to pass, got: %v", err)
	}
}

func TestGuardTerminal(t *testing.T) {
	ctx := context.Background()

	terminalStates := []State{StateCompleted, StateFailed, StateAborted}
	for _, term := range terminalStates {
		tc := TransitionContext{
			RunID:        "run-1",
			CurrentState: term,
			TargetState:  StatePending,
		}
		err := GuardTerminal(ctx, tc)
		if !errors.Is(err, ErrTerminalStateImmutable) {
			t.Fatalf("expected ErrTerminalStateImmutable for state %s, got: %v", term, err)
		}
	}
}

func TestGuardEnforcer_FullLifecycle(t *testing.T) {
	ctx := context.Background()
	enforcer := NewGuardEnforcer()

	// 1. PENDING -> SCOPE_VALIDATING (allowed)
	err := enforcer.Enforce(ctx, TransitionContext{
		RunID:        "run-1",
		CurrentState: StatePending,
		TargetState:  StateScopeValidating,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 2. SCOPE_VALIDATING -> QUEUED without token (rejected)
	err = enforcer.Enforce(ctx, TransitionContext{
		RunID:        "run-1",
		CurrentState: StateScopeValidating,
		TargetState:  StateQueued,
	})
	if !errors.Is(err, ErrScopeTokenRequired) {
		t.Fatalf("expected ErrScopeTokenRequired, got: %v", err)
	}

	// 3. SCOPE_VALIDATING -> QUEUED with token (allowed)
	err = enforcer.Enforce(ctx, TransitionContext{
		RunID:            "run-1",
		CurrentState:     StateScopeValidating,
		TargetState:      StateQueued,
		SignedScopeToken: []byte("token"),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 4. QUEUED -> DISPATCHED without session (rejected)
	err = enforcer.Enforce(ctx, TransitionContext{
		RunID:        "run-1",
		CurrentState: StateQueued,
		TargetState:  StateDispatched,
	})
	if !errors.Is(err, ErrSessionRequired) {
		t.Fatalf("expected ErrSessionRequired, got: %v", err)
	}

	// 5. QUEUED -> DISPATCHED with session (allowed)
	err = enforcer.Enforce(ctx, TransitionContext{
		RunID:        "run-1",
		CurrentState: StateQueued,
		TargetState:  StateDispatched,
		SessionID:    "sess-1",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
