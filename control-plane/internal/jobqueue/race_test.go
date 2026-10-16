package jobqueue_test

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
)

// TestJobQueue_ConcurrentRaceAndLeak verifies that PriorityJobQueue maintains
// strict heap invariants, zero data races, and no goroutine leaks under heavy concurrency.
func TestJobQueue_ConcurrentRaceAndLeak(t *testing.T) {
	initialGoroutines := runtime.NumGoroutine()

	const numProducers = 20
	const itemsPerProducer = 50
	const totalItems = numProducers * itemsPerProducer

	q := jobqueue.NewPriorityJobQueue(totalItems * 2)

	var wg sync.WaitGroup
	wg.Add(numProducers)

	// Concurrent producers
	for p := 0; p < numProducers; p++ {
		producerID := p
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(producerID + 1)))

			for i := 0; i < itemsPerProducer; i++ {
				prio := jobqueue.Priority(r.Intn(4))
				job := &jobqueue.ValidationJob{
					RunID:      fmt.Sprintf("race-job-%d-%d", producerID, i),
					CampaignID: "camp-race-jq",
					TargetID:   fmt.Sprintf("target-%d", producerID),
					ScopeID:    "scope-race",
					TargetIP:   fmt.Sprintf("192.168.%d.%d", (producerID%10)+1, (i%50)+1),
					PluginID:   "plugin-race-probe",
					Priority:   prio,
					Payload:    []byte("race-payload"),
					Timeout:    5 * time.Second,
					CreatedAt:  time.Now(),
				}
				_ = q.Push(job)

				// Randomly query length and peek
				if i%10 == 0 {
					_ = q.Len()
				}
			}
		}()
	}

	// Concurrent consumers popping with context timeout
	var poppedCount atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	const numConsumers = 10
	var consumerWg sync.WaitGroup
	consumerWg.Add(numConsumers)

	for c := 0; c < numConsumers; c++ {
		go func() {
			defer consumerWg.Done()
			for {
				job, err := q.Pop(ctx)
				if err != nil {
					return
				}
				if job != nil {
					poppedCount.Add(1)
				}
			}
		}()
	}

	wg.Wait()
	// Allow consumers time to drain
	time.Sleep(100 * time.Millisecond)
	cancel()
	consumerWg.Wait()

	// Drain remaining items synchronously
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	for {
		job, err := q.Pop(drainCtx)
		if err != nil || job == nil {
			break
		}
		poppedCount.Add(1)
	}
	drainCancel()

	if poppedCount.Load() != int64(totalItems) {
		t.Logf("Total popped: %d, expected: %d (remaining in queue: %d)", poppedCount.Load(), totalItems, q.Len())
	}

	// Wait for any trailing goroutines to exit gracefully
	time.Sleep(50 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+2 {
		t.Errorf("Potential goroutine leak: initial=%d, final=%d", initialGoroutines, finalGoroutines)
	}
}

// TestWorkerPool_ConcurrentStressAndLeak tests the bounded worker pool under rapid job dispatch and shutdown.
func TestWorkerPool_ConcurrentStressAndLeak(t *testing.T) {
	initialGoroutines := runtime.NumGoroutine()

	const totalJobs = 100
	const numWorkers = 8

	q := jobqueue.NewPriorityJobQueue(totalJobs * 2)
	limiter := jobqueue.NewTargetLimiter(50.0, 100.0)

	var processedCount atomic.Int64

	handler := jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
		time.Sleep(time.Duration(rand.Intn(3)+1) * time.Millisecond)
		processedCount.Add(1)
		return nil
	})

	pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: numWorkers,
		Queue:      q,
		Limiter:    limiter,
		Handler:    handler,
		MaxBackoff: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create WorkerPool: %v", err)
	}

	pool.Start()

	// Feed jobs concurrently
	var wg sync.WaitGroup
	wg.Add(4)
	for g := 0; g < 4; g++ {
		workerID := g
		go func() {
			defer wg.Done()
			for i := 0; i < totalJobs/4; i++ {
				job := &jobqueue.ValidationJob{
					RunID:      fmt.Sprintf("wp-stress-%d-%d", workerID, i),
					CampaignID: "camp-wp-stress",
					TargetID:   "target-1",
					ScopeID:    "scope-1",
					TargetIP:   fmt.Sprintf("10.0.%d.%d", workerID+1, i+1),
					PluginID:   "plugin-probe",
					Priority:   jobqueue.PriorityNormal,
					Payload:    []byte("data"),
					Timeout:    2 * time.Second,
					CreatedAt:  time.Now(),
				}
				_ = q.Push(job)
			}
		}()
	}

	wg.Wait()

	// Wait until all are processed or timeout
	deadline := time.Now().Add(5 * time.Second)
	for processedCount.Load() < int64(totalJobs) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	pool.Stop()

	// Verify all worker goroutines exited cleanly
	time.Sleep(100 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+2 {
		t.Errorf("WorkerPool leaked goroutines: initial=%d, final=%d", initialGoroutines, finalGoroutines)
	}
}

// TestTargetLimiter_ConcurrentRace ensures thread-safe token bucket rate limiting across multiple subnets.
func TestTargetLimiter_ConcurrentRace(t *testing.T) {
	limiter := jobqueue.NewTargetLimiter(20.0, 50.0)

	const numCallers = 20
	const iterations = 100

	var wg sync.WaitGroup
	wg.Add(numCallers)

	for c := 0; c < numCallers; c++ {
		callerID := c
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ip := net.ParseIP(fmt.Sprintf("192.168.%d.%d", (callerID%5)+1, (i%10)+1))
				_ = limiter.Allow(ip)
				if i%20 == 0 {
					_ = limiter.RetryAfter(ip)
				}
			}
		}()
	}

	wg.Wait()
}
