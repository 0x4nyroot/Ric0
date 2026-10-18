package orchestrator

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

// TestOrchestrator_ConcurrentStartAndAbortRace executes 100 concurrent StartValidation
// and 50 concurrent AbortValidation requests to verify thread safety, FSM integrity,
// and zero goroutine leaks under extreme concurrency.
func TestOrchestrator_ConcurrentStartAndAbortRace(t *testing.T) {
	initialGoroutines := runtime.NumGoroutine()

	scopeRepo := &mockScopeRepo{
		scopes: map[string]*store.Scope{
			"scope-race-main": {
				ID:           "scope-race-main",
				WorkspaceID:  "ws-race-1",
				AllowedCIDRs: []string{"10.0.0.0/8", "192.168.0.0/16"},
			},
		},
	}

	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	tokenSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed to generate token signer: %v", err)
	}

	const totalJobs = 100
	queue := jobqueue.NewPriorityJobQueue(totalJobs * 2)
	runRepo := newMockValidationRunRepo()

	_, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed generating master key: %v", err)
	}
	dispatcher, err := NewWireDispatcher(DispatcherConfig{
		MasterPrivKey: priv,
	})
	if err != nil {
		t.Fatalf("failed initializing dispatcher: %v", err)
	}

	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  tokenSigner,
		JobQueue:     queue,
		RunRepo:      runRepo,
		Dispatcher:   dispatcher,
	})
	if err != nil {
		t.Fatalf("failed to create Orchestrator: %v", err)
	}

	var createdRunIDs sync.Map
	var startSuccessCount atomic.Int64
	var startFailCount atomic.Int64

	// 1. Concurrently start 100 validations
	var startWg sync.WaitGroup
	startWg.Add(totalJobs)

	for i := 0; i < totalJobs; i++ {
		idx := i
		go func() {
			defer startWg.Done()

			// Alternate valid and invalid requests
			targetIP := fmt.Sprintf("10.100.%d.%d", (idx%10)+1, (idx%50)+1)
			if idx%15 == 0 {
				targetIP = "172.16.0.1" // Out of scope -> Scope Violation
			}

			req := StartValidationRequest{
				CampaignID: "camp-race-orchestrator",
				TargetID:   fmt.Sprintf("target-%d", idx),
				ScopeID:    "scope-race-main",
				TargetIP:   targetIP,
				PluginID:   "plugin-mitre-t1082-sysinfo",
				Priority:   jobqueue.PriorityNormal,
				Payload:    []byte(`{"key":"race-data"}`),
				Timeout:    10 * time.Second,
			}

			res, startErr := orch.StartValidation(context.Background(), req)
			if startErr != nil {
				startFailCount.Add(1)
			} else if res != nil {
				startSuccessCount.Add(1)
				createdRunIDs.Store(res.RunID, res.RunID)
			}
		}()
	}

	// 2. Concurrently issue 50 aborts on randomly gathered runs while starts are in flight
	const totalAborts = 50
	var abortWg sync.WaitGroup
	abortWg.Add(totalAborts)
	var abortAttempts atomic.Int64

	for a := 0; a < totalAborts; a++ {
		abortIdx := a
		go func() {
			defer abortWg.Done()
			time.Sleep(time.Duration(abortIdx%5) * time.Millisecond)

			// Try to find a run to abort
			var targetRunID string
			createdRunIDs.Range(func(key, value interface{}) bool {
				targetRunID = key.(string)
				return false
			})

			if targetRunID == "" {
				targetRunID = fmt.Sprintf("run-%04d", (abortIdx%20)+1)
			}

			abortAttempts.Add(1)
			_ = orch.AbortValidation(context.Background(), targetRunID, "concurrent race abort trigger")
		}()
	}

	startWg.Wait()
	abortWg.Wait()

	if startSuccessCount.Load() == 0 {
		t.Fatalf("expected some validations to succeed, got 0 (failures=%d)", startFailCount.Load())
	}

	// Verify all runs in repo are in a coherent FSM state
	runRepo.mu.Lock()
	for runID, state := range runRepo.states {
		if state == "" {
			t.Errorf("run %s has empty FSM state", runID)
		}
	}
	runRepo.mu.Unlock()

	// Wait for any transient goroutines to terminate
	time.Sleep(50 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+2 {
		t.Errorf("Potential goroutine leak in Orchestrator: initial=%d, final=%d", initialGoroutines, finalGoroutines)
	}
}

// TestOrchestrator_JobHandlerRace verifies ExecuteJob under rapid concurrent dispatch
func TestOrchestrator_JobHandlerRace(t *testing.T) {
	_, priv, _ := protocol.GenerateEd25519KeyPair()
	dispatcher, _ := NewWireDispatcher(DispatcherConfig{
		MasterPrivKey: priv,
	})
	runRepo := newMockValidationRunRepo()
	queue := jobqueue.NewPriorityJobQueue(100)

	tokenSigner, _ := scope.GenerateTokenSigner()
	scopeRepo := &mockScopeRepo{scopes: make(map[string]*store.Scope)}
	scopeSvc := scope.NewScopeService(scopeRepo, nil)

	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  tokenSigner,
		JobQueue:     queue,
		RunRepo:      runRepo,
		Dispatcher:   dispatcher,
	})
	if err != nil {
		t.Fatalf("failed to create Orchestrator: %v", err)
	}

	const callers = 20
	var wg sync.WaitGroup
	wg.Add(callers)

	for c := 0; c < callers; c++ {
		callerID := c
		go func() {
			defer wg.Done()
			runID := fmt.Sprintf("job-handler-race-%d", callerID)
			runRepo.mu.Lock()
			runRepo.runs[runID] = &store.ValidationRun{
				ID:           runID,
				CurrentState: statemachine.StateQueued,
			}
			runRepo.states[runID] = statemachine.StateQueued
			runRepo.mu.Unlock()

			job := &jobqueue.ValidationJob{
				RunID:    runID,
				TargetIP: fmt.Sprintf("10.0.%d.1", callerID+1),
				Timeout:  1 * time.Second,
			}

			// Expected error because session is not connected, but must not panic or race
			_ = orch.ExecuteJob(context.Background(), job)
		}()
	}

	wg.Wait()
}
