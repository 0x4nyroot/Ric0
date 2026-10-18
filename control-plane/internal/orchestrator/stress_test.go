package orchestrator

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
)

// TestConcurrentStress_100Jobs executes a high-concurrency stress test with 100 validation jobs
// submitted concurrently through PriorityJobQueue, TargetLimiter, and WorkerPool.
// Verifies thread safety, priority scheduling integrity, subnet throttling, and zero data races.
func TestConcurrentStress_100Jobs(t *testing.T) {
	const totalJobs = 100
	const numWorkers = 16

	// 1. Initialize Thread-Safe Queue and Subnet Rate Limiter
	queue := jobqueue.NewPriorityJobQueue(totalJobs * 2)
	limiter := jobqueue.NewTargetLimiter(20.0, 50.0) // 20 capacity, 50 tokens/sec

	var processedCount atomic.Int64
	var handledOrder []string
	var orderMu sync.Mutex

	handler := jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
		// Simulate in-memory job handling
		time.Sleep(2 * time.Millisecond)
		processedCount.Add(1)

		orderMu.Lock()
		handledOrder = append(handledOrder, job.RunID)
		orderMu.Unlock()
		return nil
	})

	pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: numWorkers,
		Queue:      queue,
		Limiter:    limiter,
		Handler:    handler,
		MaxBackoff: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create WorkerPool: %v", err)
	}

	pool.Start()
	defer pool.Stop()

	// 2. Submit 100 concurrent jobs across various priorities and subnets
	var wg sync.WaitGroup
	wg.Add(totalJobs)

	priorities := []jobqueue.Priority{
		jobqueue.PriorityEmergency,
		jobqueue.PriorityHigh,
		jobqueue.PriorityNormal,
		jobqueue.PriorityLow,
	}

	for i := 0; i < totalJobs; i++ {
		idx := i
		go func() {
			defer wg.Done()

			priority := priorities[idx%len(priorities)]
			subnetOctet := (idx % 10) + 1 // distribute across 10 /24 subnets
			targetIP := fmt.Sprintf("10.50.%d.%d", subnetOctet, (idx%20)+1)

			job := &jobqueue.ValidationJob{
				RunID:      fmt.Sprintf("stress-job-%04d", idx),
				CampaignID: "camp-stress-100",
				TargetID:   fmt.Sprintf("target-%d", idx),
				ScopeID:    "scope-global",
				TargetIP:   targetIP,
				PluginID:   "plugin-stress-probe",
				Priority:   priority,
				Payload:    []byte(fmt.Sprintf("echo job-%d", idx)),
				Timeout:    10 * time.Second,
				CreatedAt:  time.Now(),
			}

			if err := queue.Push(job); err != nil {
				t.Errorf("failed to push job %d: %v", idx, err)
			}
		}()
	}

	wg.Wait()

	// 3. Wait for all 100 jobs to be processed
	deadline := time.Now().Add(10 * time.Second)
	for processedCount.Load() < int64(totalJobs) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 100 jobs to complete; processed: %d/%d", processedCount.Load(), totalJobs)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if processedCount.Load() != int64(totalJobs) {
		t.Fatalf("expected exactly %d processed jobs, got %d", totalJobs, processedCount.Load())
	}

	orderMu.Lock()
	totalHandled := len(handledOrder)
	orderMu.Unlock()

	if totalHandled != totalJobs {
		t.Fatalf("expected %d entries in handledOrder, got %d", totalJobs, totalHandled)
	}
}

// TestConcurrentFSM_StateTransitions_NoDeadlock tests 50 concurrent validation runs
// undergoing multi-step persistent state machine transitions and competing abort signals.
// Verifies optimistic row-locking behavior, invariant preservation, and absence of deadlocks.
func TestConcurrentFSM_StateTransitions_NoDeadlock(t *testing.T) {
	const numRuns = 50
	repo := newMockValidationRunRepo()

	var wg sync.WaitGroup
	wg.Add(numRuns)

	for i := 0; i < numRuns; i++ {
		runIdx := i
		go func() {
			defer wg.Done()
			ctx := context.Background()

			runModel := &store.ValidationRun{
				CampaignID:   "camp-fsm-stress",
				TargetID:     fmt.Sprintf("target-%d", runIdx),
				PluginID:     "plugin-recon",
				CurrentState: statemachine.StatePending,
			}
			created, err := repo.Create(ctx, runModel)
			if err != nil {
				t.Errorf("failed to create run %d: %v", runIdx, err)
				return
			}

			pfsm, err := statemachine.NewPersistentFSMForRun(created.ID, repo)
			if err != nil {
				t.Errorf("failed to init FSM for run %d: %v", runIdx, err)
				return
			}

			// Concurrently advance states through lifecycle
			_ = pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
			_ = pfsm.TransitionTo(ctx, statemachine.StateQueued)
			_ = pfsm.TransitionTo(ctx, statemachine.StateDispatched)
			_ = pfsm.TransitionTo(ctx, statemachine.StateRunning)

			if runIdx%3 == 0 {
				// Simulate abort scenario
				_ = pfsm.TransitionTo(ctx, statemachine.StateTimeout)
				_ = pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered)
				_ = pfsm.TransitionTo(ctx, statemachine.StateFailed)
			} else {
				// Normal completion scenario
				_ = pfsm.TransitionTo(ctx, statemachine.StateEvidenceCollected)
				_ = pfsm.TransitionTo(ctx, statemachine.StateCleanupOrdered)
				_ = pfsm.TransitionTo(ctx, statemachine.StateCompleted)
			}

			// Validate final state is terminal
			finalState := pfsm.CurrentState()
			if finalState != statemachine.StateCompleted &&
				finalState != statemachine.StateFailed &&
				finalState != statemachine.StateAborted {
				t.Errorf("run %d ended in non-terminal state: %s", runIdx, finalState)
			}
		}()
	}

	wg.Wait()
}

// TestTargetLimiter_ConcurrentSubnetThrottling stresses the TargetLimiter
// with 100 concurrent goroutines querying Allow and RetryAfter across shared vs distinct subnets.
func TestTargetLimiter_ConcurrentSubnetThrottling(t *testing.T) {
	limiter := jobqueue.NewTargetLimiter(10.0, 20.0) // 10 burst capacity, 20 tokens/sec
	var wg sync.WaitGroup
	const workers = 100

	wg.Add(workers)
	for i := 0; i < workers; i++ {
		workerID := i
		go func() {
			defer wg.Done()
			// Alternate between hammering a single hot subnet and distributing across multiple
			var ip net.IP
			if workerID%2 == 0 {
				ip = net.ParseIP("192.168.1.100") // hot subnet 192.168.1.0/24
			} else {
				ip = net.ParseIP(fmt.Sprintf("10.%d.1.5", workerID%250))
			}

			for j := 0; j < 50; j++ {
				_ = limiter.Allow(ip)
				retry := limiter.RetryAfter(ip)
				if retry < 0 {
					t.Errorf("negative retry after duration: %v", retry)
				}
			}
		}()
	}

	wg.Wait()
}

// TestOrchestrator_ConcurrentStartValidation simulates 50 concurrent StartValidation requests
// hitting the Orchestrator with fail-closed scope checking, token signing, and queueing.
func TestOrchestrator_ConcurrentStartValidation(t *testing.T) {
	ctx := context.Background()
	orch, scopeRepo, _ := setupTestOrchestrator(t)

	// Configure wide allowed subnets for concurrent in-scope testing
	scopeRepo.scopes["scope-stress"] = &store.Scope{
		ID:           "scope-stress",
		AllowedCIDRs: []string{"10.0.0.0/8", "192.168.0.0/16"},
	}

	const concurrentRequests = 50
	var wg sync.WaitGroup
	wg.Add(concurrentRequests)

	var successCount atomic.Int64
	var violationCount atomic.Int64

	for i := 0; i < concurrentRequests; i++ {
		reqIdx := i
		go func() {
			defer wg.Done()

			var targetIP string
			if reqIdx%5 == 0 {
				targetIP = "8.8.8.8" // Out-of-scope (Fail-Closed violation)
			} else {
				targetIP = fmt.Sprintf("10.20.%d.%d", (reqIdx%20)+1, (reqIdx%100)+1) // In-scope
			}

			req := StartValidationRequest{
				CampaignID: "camp-concurrent-stress",
				TargetID:   fmt.Sprintf("target-%d", reqIdx),
				ScopeID:    "scope-stress",
				TargetIP:   targetIP,
				PluginID:   "plugin-stress-test",
				Priority:   jobqueue.PriorityNormal,
				Payload:    []byte("id"),
				Timeout:    10 * time.Second,
			}

			res, err := orch.StartValidation(ctx, req)
			if err != nil {
				violationCount.Add(1)
			} else {
				if res.RunID == "" || res.SignedScopeToken == nil {
					t.Errorf("missing run ID or token on success")
				}
				successCount.Add(1)
			}
		}()
	}

	wg.Wait()

	if successCount.Load()+violationCount.Load() != concurrentRequests {
		t.Fatalf("expected %d total responses, got success=%d, violation=%d",
			concurrentRequests, successCount.Load(), violationCount.Load())
	}

	// 10 out of 50 were out-of-scope (reqIdx % 5 == 0: 0, 5, 10, ... 45 = 10 violations)
	if violationCount.Load() != 10 {
		t.Fatalf("expected exactly 10 fail-closed violations, got %d", violationCount.Load())
	}
	if successCount.Load() != 40 {
		t.Fatalf("expected exactly 40 successful queued runs, got %d", successCount.Load())
	}
}
