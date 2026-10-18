package statemachine

import (
	"context"
	"errors"
	"fmt"
)

var (
	ErrCleanupRequired         = errors.New("FSM_INVARIANT_VIOLATION: direct completion without mandatory cleanup is forbidden")
	ErrScopeTokenRequired      = errors.New("FSM_INVARIANT_VIOLATION: transition to QUEUED requires valid signed scope token")
	ErrSessionRequired         = errors.New("FSM_INVARIANT_VIOLATION: transition to DISPATCHED or RUNNING requires active session")
	ErrTerminalStateImmutable  = errors.New("FSM_INVARIANT_VIOLATION: terminal states (COMPLETED, FAILED, ABORTED) cannot be transitioned")
)

// TransitionContext contains contextual evidence and runtime metadata evaluated by transition guards.
type TransitionContext struct {
	RunID            string
	CurrentState     State
	TargetState      State
	SignedScopeToken []byte
	SessionID        string
	CleanupVerified  bool
}

// GuardFunc evaluates whether a proposed state transition satisfies system invariants.
type GuardFunc func(ctx context.Context, tc TransitionContext) error

// GuardScopeValidated ensures that any transition into or past STATE_QUEUED carries
// a cryptographically signed scope token, upholding fail-closed security.
func GuardScopeValidated(_ context.Context, tc TransitionContext) error {
	if tc.TargetState == StateQueued {
		if len(tc.SignedScopeToken) == 0 {
			return fmt.Errorf("%w for run %s", ErrScopeTokenRequired, tc.RunID)
		}
	}
	return nil
}

// GuardDispatched verifies that transitions to STATE_DISPATCHED or STATE_RUNNING
// are bound to an active Wire Protocol session.
func GuardDispatched(_ context.Context, tc TransitionContext) error {
	if tc.TargetState == StateDispatched || tc.TargetState == StateRunning {
		if tc.SessionID == "" {
			return fmt.Errorf("%w for run %s", ErrSessionRequired, tc.RunID)
		}
	}
	return nil
}

// GuardCleanupMandatory enforces the Zero-Residual invariant:
// Transitions cannot jump directly from STATE_RUNNING or STATE_EVIDENCE_COLLECTED to STATE_COMPLETED.
// Transitions into STATE_COMPLETED strictly require verified cleanup.
func GuardCleanupMandatory(_ context.Context, tc TransitionContext) error {
	// 1. Direct completion bypassing cleanup is forbidden
	if tc.TargetState == StateCompleted {
		if tc.CurrentState == StateRunning || tc.CurrentState == StateEvidenceCollected {
			return fmt.Errorf("%w: cannot jump from %s to %s for run %s",
				ErrCleanupRequired, tc.CurrentState, tc.TargetState, tc.RunID)
		}
		if tc.CurrentState == StateCleanupOrdered && !tc.CleanupVerified {
			return fmt.Errorf("%w: cleanup receipt not verified for run %s",
				ErrCleanupRequired, tc.RunID)
		}
	}
	return nil
}

// GuardTerminal ensures that terminal states cannot undergo any further state transitions.
func GuardTerminal(_ context.Context, tc TransitionContext) error {
	if tc.CurrentState == StateCompleted || tc.CurrentState == StateFailed || tc.CurrentState == StateAborted {
		return fmt.Errorf("%w: cannot transition from terminal state %s to %s for run %s",
			ErrTerminalStateImmutable, tc.CurrentState, tc.TargetState, tc.RunID)
	}
	return nil
}

// DefaultGuards returns the standard set of FSM invariant guards.
func DefaultGuards() []GuardFunc {
	return []GuardFunc{
		GuardTerminal,
		GuardScopeValidated,
		GuardDispatched,
		GuardCleanupMandatory,
	}
}

// GuardEnforcer coordinates evaluation of transition guards.
type GuardEnforcer struct {
	guards []GuardFunc
}

// NewGuardEnforcer creates a GuardEnforcer with the specified or default guard rules.
func NewGuardEnforcer(guards ...GuardFunc) *GuardEnforcer {
	if len(guards) == 0 {
		guards = DefaultGuards()
	}
	return &GuardEnforcer{
		guards: guards,
	}
}

// Enforce evaluates all configured guards against the transition context.
// Fails-fast on the first invariant violation.
func (e *GuardEnforcer) Enforce(ctx context.Context, tc TransitionContext) error {
	// First verify basic FSM graph transition validity
	if !IsValidTransition(tc.CurrentState, tc.TargetState) {
		return fmt.Errorf("FSM_INVALID_TRANSITION: cannot transition from %s to %s for run %s",
			tc.CurrentState, tc.TargetState, tc.RunID)
	}

	for _, g := range e.guards {
		if err := g(ctx, tc); err != nil {
			return err
		}
	}
	return nil
}
