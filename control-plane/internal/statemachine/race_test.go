package statemachine_test

import (
	"context"
	"fmt"
	"math/rand"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
)

// TestGuards_ConcurrentEvaluationRace verifies that GuardEnforcer handles
// highly concurrent evaluations without race conditions or memory corruption.
func TestGuards_ConcurrentEvaluationRace(t *testing.T) {
	initialGoroutines := runtime.NumGoroutine()

	enforcer := statemachine.NewGuardEnforcer()

	const numGoroutines = 50
	const iterations = 100

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	var successCount atomic.Int64
	var violationCount atomic.Int64

	for g := 0; g < numGoroutines; g++ {
		workerID := g
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(workerID + 1)))

			for i := 0; i < iterations; i++ {
				// Random scenario: valid transition vs invariant violation
				isValid := r.Intn(2) == 0

				var tc statemachine.TransitionContext
				if isValid {
					tc = statemachine.TransitionContext{
						RunID:            fmt.Sprintf("race-run-%d-%d", workerID, i),
						CurrentState:     statemachine.StateCleanupOrdered,
						TargetState:      statemachine.StateCompleted,
						SignedScopeToken: []byte("valid-signed-token"),
						SessionID:        "session-active-123",
						CleanupVerified:  true,
					}
				} else {
					// Direct completion without cleanup (invariant violation)
					tc = statemachine.TransitionContext{
						RunID:            fmt.Sprintf("race-run-bad-%d-%d", workerID, i),
						CurrentState:     statemachine.StateRunning,
						TargetState:      statemachine.StateCompleted,
						SignedScopeToken: []byte("token"),
						SessionID:        "session-active-123",
						CleanupVerified:  false,
					}
				}

				err := enforcer.Enforce(context.Background(), tc)
				if err == nil {
					successCount.Add(1)
				} else {
					violationCount.Add(1)
				}
			}
		}()
	}

	wg.Wait()

	if successCount.Load() == 0 || violationCount.Load() == 0 {
		t.Errorf("Expected mix of success and violations, got success=%d, violations=%d",
			successCount.Load(), violationCount.Load())
	}

	time.Sleep(50 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+2 {
		t.Errorf("Goroutine leak in guards evaluation: initial=%d, final=%d", initialGoroutines, finalGoroutines)
	}
}

// TestFSM_StateLifecycleTransitionsRace tests concurrent queries and state validations
func TestFSM_StateLifecycleTransitionsRace(t *testing.T) {
	states := []statemachine.State{
		statemachine.StatePending,
		statemachine.StateScopeValidating,
		statemachine.StateQueued,
		statemachine.StateDispatched,
		statemachine.StateRunning,
		statemachine.StateEvidenceCollected,
		statemachine.StateCleanupOrdered,
		statemachine.StateCompleted,
		statemachine.StateFailed,
		statemachine.StateAborted,
	}

	const callers = 30
	var wg sync.WaitGroup
	wg.Add(callers)

	for c := 0; c < callers; c++ {
		callerID := c
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				fromState := states[(callerID+i)%len(states)]
				toState := states[(callerID+i+1)%len(states)]

				_ = statemachine.IsValidTransition(fromState, toState)
			}
		}()
	}

	wg.Wait()
}
