package jobqueue_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
)

// TestJobQueue_StrictBackpressureOnCapacityOverflow verifies that when PriorityJobQueue
// capacity is exhausted, subsequent Push operations fail-fast with ErrQueueFull,
// preventing uncontrolled memory growth and backpressuring callers.
func TestJobQueue_StrictBackpressureOnCapacityOverflow(t *testing.T) {
	const capacity = 20
	q := jobqueue.NewPriorityJobQueue(capacity)

	// 1. Fill the queue to exact capacity
	for i := 0; i < capacity; i++ {
		job := &jobqueue.ValidationJob{
			RunID:      fmt.Sprintf("backpressure-fill-%03d", i),
			CampaignID: "camp-bp-1",
			TargetID:   "target-bp",
			ScopeID:    "scope-bp",
			TargetIP:   "10.0.1.10",
			PluginID:   "plugin-bp",
			Priority:   jobqueue.PriorityNormal,
			Payload:    []byte("data"),
			Timeout:    5 * time.Second,
			CreatedAt:  time.Now(),
		}
		if err := q.Push(job); err != nil {
			t.Fatalf("expected job %d to fit in capacity %d, got err: %v", i, capacity, err)
		}
	}

	if q.Len() != capacity {
		t.Fatalf("expected queue length %d, got %d", capacity, q.Len())
	}

	// 2. Attempt pushing beyond capacity; must strictly return ErrQueueFull
	overflowJob := &jobqueue.ValidationJob{
		RunID:      "backpressure-overflow-001",
		CampaignID: "camp-bp-1",
		TargetID:   "target-bp",
		ScopeID:    "scope-bp",
		TargetIP:   "10.0.1.10",
		PluginID:   "plugin-bp",
		Priority:   jobqueue.PriorityEmergency,
		Payload:    []byte("emergency-overflow"),
		Timeout:    5 * time.Second,
		CreatedAt:  time.Now(),
	}

	err := q.Push(overflowJob)
	if !errors.Is(err, jobqueue.ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull on capacity overflow, got: %v", err)
	}

	// 3. Concurrently hammer the full queue with 50 goroutines; all must receive ErrQueueFull
	const concurrentAttempts = 50
	var wg sync.WaitGroup
	wg.Add(concurrentAttempts)
	var rejectionCount atomic.Int64

	for i := 0; i < concurrentAttempts; i++ {
		idx := i
		go func() {
			defer wg.Done()
			j := &jobqueue.ValidationJob{
				RunID:      fmt.Sprintf("overflow-concurrent-%03d", idx),
				CampaignID: "camp-bp-1",
				TargetID:   "target-bp",
				ScopeID:    "scope-bp",
				TargetIP:   "10.0.1.10",
				PluginID:   "plugin-bp",
				Priority:   jobqueue.PriorityHigh,
				Payload:    []byte("concurrent-data"),
				Timeout:    5 * time.Second,
				CreatedAt:  time.Now(),
			}
			pushErr := q.Push(j)
			if errors.Is(pushErr, jobqueue.ErrQueueFull) {
				rejectionCount.Add(1)
			}
		}()
	}

	wg.Wait()

	if rejectionCount.Load() != int64(concurrentAttempts) {
		t.Fatalf("expected %d rejections, got %d", concurrentAttempts, rejectionCount.Load())
	}

	// 4. Pop 5 items to relieve pressure
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		job, popErr := q.Pop(ctx)
		if popErr != nil || job == nil {
			t.Fatalf("failed popping item %d: %v", i, popErr)
		}
	}

	if q.Len() != capacity-5 {
		t.Fatalf("expected queue length %d after pop, got %d", capacity-5, q.Len())
	}

	// 5. Now push should succeed again (backpressure relieved)
	relievedJob := &jobqueue.ValidationJob{
		RunID:      "backpressure-relieved-001",
		CampaignID: "camp-bp-1",
		TargetID:   "target-bp",
		ScopeID:    "scope-bp",
		TargetIP:   "10.0.1.10",
		PluginID:   "plugin-bp",
		Priority:   jobqueue.PriorityNormal,
		Payload:    []byte("relieved-data"),
		Timeout:    5 * time.Second,
		CreatedAt:  time.Now(),
	}

	if err := q.Push(relievedJob); err != nil {
		t.Fatalf("expected push to succeed after backpressure relief, got: %v", err)
	}
}
