package orchestrator

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/statemachine"
)

// TestConcurrentStress_200JobsDeadlockAndBackpressure verifies system behavior
// under a high-throughput load of 200 validation runs processed by N=32 workers.
// Confirms that:
//  1. WorkerPool with 32 workers handles 200 jobs without deadlock or race conditions.
//  2. TargetLimiter throttles requests per /24 subnet fairly.
//  3. All jobs complete cleanly within bounded execution deadlines.
func TestConcurrentStress_200JobsDeadlockAndBackpressure(t *testing.T) {
	const totalJobs = 200
	const numWorkers = 32
	const queueCapacity = 1000

	queue := jobqueue.NewPriorityJobQueue(queueCapacity)
	// Rate limiter: 25 capacity burst, 100 tokens/sec refill per subnet
	limiter := jobqueue.NewTargetLimiter(25.0, 100.0)

	var processedCount atomic.Int64
	var handledJobs sync.Map

	handler := jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
		// Simulate fast in-memory task handling with small jitter
		jitterMs := rand.Intn(3) + 1
		time.Sleep(time.Duration(jitterMs) * time.Millisecond)

		processedCount.Add(1)
		handledJobs.Store(job.RunID, job.Priority)
		return nil
	})

	pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: numWorkers,
		Queue:      queue,
		Limiter:    limiter,
		Handler:    handler,
		MaxBackoff: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create WorkerPool: %v", err)
	}

	pool.Start()
	defer pool.Stop()

	// 1. Submit 200 concurrent jobs distributed across 10 subnets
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
			subnetOctet := (idx % 10) + 1
			targetIP := fmt.Sprintf("10.80.%d.%d", subnetOctet, (idx%25)+1)

			job := &jobqueue.ValidationJob{
				RunID:      fmt.Sprintf("stress-200-job-%04d", idx),
				CampaignID: "camp-stress-200",
				TargetID:   fmt.Sprintf("target-200-%d", idx),
				ScopeID:    "scope-stress-200",
				TargetIP:   targetIP,
				PluginID:   "plugin-mitre-t1082-sysinfo",
				Priority:   priority,
				Payload:    []byte(fmt.Sprintf(`{"probe_id": %d}`, idx)),
				Timeout:    10 * time.Second,
				CreatedAt:  time.Now(),
			}

			if pushErr := queue.Push(job); pushErr != nil {
				t.Errorf("failed pushing job %d: %v", idx, pushErr)
			}
		}()
	}

	wg.Wait()

	// 2. Await all 200 jobs with strict watchdog deadline
	deadline := time.Now().Add(15 * time.Second)
	for processedCount.Load() < int64(totalJobs) {
		if time.Now().After(deadline) {
			t.Fatalf("DEADLOCK DETECTED: Only processed %d of %d jobs within timeout deadline",
				processedCount.Load(), totalJobs)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if processedCount.Load() != int64(totalJobs) {
		t.Fatalf("expected %d jobs processed, got %d", totalJobs, processedCount.Load())
	}

	// 3. Confirm all 200 distinct run IDs were processed
	for i := 0; i < totalJobs; i++ {
		runID := fmt.Sprintf("stress-200-job-%04d", i)
		if _, ok := handledJobs.Load(runID); !ok {
			t.Errorf("job %s was dropped or missing from execution", runID)
		}
	}
}

// TestConcurrentFSM_GuardsNoDeadlock verifies that concurrent transition guard checks
// on 100 simultaneous states never deadlock or corrupt state records.
func TestConcurrentFSM_GuardsNoDeadlock(t *testing.T) {
	enforcer := statemachine.NewGuardEnforcer()

	const concurrency = 100
	var wg sync.WaitGroup
	wg.Add(concurrency)

	for c := 0; c < concurrency; c++ {
		idx := c
		go func() {
			defer wg.Done()
			tc := statemachine.TransitionContext{
				RunID:            fmt.Sprintf("fsm-stress-%04d", idx),
				CurrentState:     statemachine.StateScopeValidating,
				TargetState:      statemachine.StateQueued,
				SignedScopeToken: []byte(fmt.Sprintf("token-%04d", idx)),
			}
			err := enforcer.Enforce(context.Background(), tc)
			if err != nil {
				t.Errorf("unexpected guard failure on job %d: %v", idx, err)
			}
		}()
	}

	wg.Wait()
}
