package jobqueue

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerPool_BasicExecution(t *testing.T) {
	queue := NewPriorityJobQueue(50)
	var processed atomic.Int64

	handler := JobHandlerFunc(func(ctx context.Context, job *ValidationJob) error {
		processed.Add(1)
		return nil
	})

	pool, err := NewWorkerPool(WorkerPoolConfig{
		NumWorkers: 4,
		Queue:      queue,
		Handler:    handler,
	})
	if err != nil {
		t.Fatalf("failed to create pool: %v", err)
	}

	numJobs := 20
	for i := 0; i < numJobs; i++ {
		_ = queue.Push(&ValidationJob{
			RunID:    fmt.Sprintf("job-%d", i),
			Priority: PriorityNormal,
		})
	}

	pool.Start()

	// Wait for all jobs to be processed
	deadline := time.Now().Add(3 * time.Second)
	for processed.Load() < int64(numJobs) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if processed.Load() != int64(numJobs) {
		t.Fatalf("expected %d jobs processed, got %d", numJobs, processed.Load())
	}

	pool.Stop()
	if !pool.IsStopped() {
		t.Fatal("expected pool to be marked stopped")
	}
}

func TestWorkerPool_BoundedConcurrency(t *testing.T) {
	queue := NewPriorityJobQueue(50)
	numWorkers := 3

	var currentActive atomic.Int64
	var maxActive atomic.Int64
	var processed atomic.Int64

	handler := JobHandlerFunc(func(ctx context.Context, job *ValidationJob) error {
		act := currentActive.Add(1)
		for {
			max := maxActive.Load()
			if act <= max || maxActive.CompareAndSwap(max, act) {
				break
			}
		}

		time.Sleep(20 * time.Millisecond)
		currentActive.Add(-1)
		processed.Add(1)
		return nil
	})

	pool, _ := NewWorkerPool(WorkerPoolConfig{
		NumWorkers: numWorkers,
		Queue:      queue,
		Handler:    handler,
	})

	numJobs := 15
	for i := 0; i < numJobs; i++ {
		_ = queue.Push(&ValidationJob{
			RunID:    fmt.Sprintf("job-conc-%d", i),
			Priority: PriorityHigh,
		})
	}

	pool.Start()

	deadline := time.Now().Add(3 * time.Second)
	for processed.Load() < int64(numJobs) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	pool.Stop()

	if maxActive.Load() > int64(numWorkers) {
		t.Fatalf("concurrency limit violated: max active %d exceeded limit %d", maxActive.Load(), numWorkers)
	}
}

func TestWorkerPool_SubnetBackpressure(t *testing.T) {
	queue := NewPriorityJobQueue(20)
	// Limiter: 1 token capacity, 5 tokens/sec (0.2s per token)
	limiter := NewTargetLimiter(1.0, 5.0)

	var executionTimes []time.Time
	var mu sync.Mutex

	handler := JobHandlerFunc(func(ctx context.Context, job *ValidationJob) error {
		mu.Lock()
		executionTimes = append(executionTimes, time.Now())
		mu.Unlock()
		return nil
	})

	pool, _ := NewWorkerPool(WorkerPoolConfig{
		NumWorkers: 2,
		Queue:      queue,
		Limiter:    limiter,
		Handler:    handler,
	})

	// Submit 3 jobs to same /24 subnet: 192.168.10.1, 192.168.10.2, 192.168.10.3
	_ = queue.Push(&ValidationJob{RunID: "j1", TargetIP: "192.168.10.1", Priority: PriorityNormal})
	_ = queue.Push(&ValidationJob{RunID: "j2", TargetIP: "192.168.10.2", Priority: PriorityNormal})
	_ = queue.Push(&ValidationJob{RunID: "j3", TargetIP: "192.168.10.3", Priority: PriorityNormal})

	pool.Start()

	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		count := len(executionTimes)
		mu.Unlock()
		if count >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	pool.Stop()

	mu.Lock()
	defer mu.Unlock()

	if len(executionTimes) != 3 {
		t.Fatalf("expected 3 jobs executed, got %d", len(executionTimes))
	}

	// First to last execution should span at least 300ms due to rate limiter throttling
	span := executionTimes[2].Sub(executionTimes[0])
	if span < 250*time.Millisecond {
		t.Fatalf("expected rate limiting delay >= 250ms, got %v", span)
	}
}

func TestWorkerPool_GracefulDrain(t *testing.T) {
	queue := NewPriorityJobQueue(10)
	var completed atomic.Int64

	handler := JobHandlerFunc(func(ctx context.Context, job *ValidationJob) error {
		time.Sleep(50 * time.Millisecond)
		completed.Add(1)
		return nil
	})

	pool, _ := NewWorkerPool(WorkerPoolConfig{
		NumWorkers: 2,
		Queue:      queue,
		Handler:    handler,
	})

	_ = queue.Push(&ValidationJob{RunID: "drain-1"})
	_ = queue.Push(&ValidationJob{RunID: "drain-2"})

	pool.Start()

	// Wait briefly so workers start executing
	time.Sleep(20 * time.Millisecond)

	// Stop pool while workers are in-flight
	pool.Stop()

	if completed.Load() != 2 {
		t.Fatalf("expected both in-flight jobs to complete during graceful drain, got %d", completed.Load())
	}
}

func TestWorkerPool_ValidationErrors(t *testing.T) {
	_, err := NewWorkerPool(WorkerPoolConfig{
		Queue:   nil,
		Handler: JobHandlerFunc(func(ctx context.Context, job *ValidationJob) error { return nil }),
	})
	if !errors.Is(err, ErrNilQueue) {
		t.Fatalf("expected ErrNilQueue, got %v", err)
	}

	_, err = NewWorkerPool(WorkerPoolConfig{
		Queue:   NewPriorityJobQueue(10),
		Handler: nil,
	})
	if !errors.Is(err, ErrNilHandler) {
		t.Fatalf("expected ErrNilHandler, got %v", err)
	}
}
