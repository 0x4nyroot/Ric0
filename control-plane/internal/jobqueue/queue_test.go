package jobqueue

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPriorityOrdering(t *testing.T) {
	q := NewPriorityJobQueue(10)

	jobs := []*ValidationJob{
		{RunID: "job-low", Priority: PriorityLow, CreatedAt: time.Now()},
		{RunID: "job-normal", Priority: PriorityNormal, CreatedAt: time.Now()},
		{RunID: "job-emergency", Priority: PriorityEmergency, CreatedAt: time.Now()},
		{RunID: "job-high", Priority: PriorityHigh, CreatedAt: time.Now()},
	}

	for _, j := range jobs {
		if err := q.Push(j); err != nil {
			t.Fatalf("unexpected Push error: %v", err)
		}
	}

	if q.Len() != 4 {
		t.Fatalf("expected queue length 4, got %d", q.Len())
	}

	expectedOrder := []string{"job-emergency", "job-high", "job-normal", "job-low"}
	for _, expectedID := range expectedOrder {
		job, err := q.Pop(context.Background())
		if err != nil {
			t.Fatalf("unexpected Pop error: %v", err)
		}
		if job.RunID != expectedID {
			t.Fatalf("expected job %s, got %s", expectedID, job.RunID)
		}
	}

	if q.Len() != 0 {
		t.Fatalf("expected queue to be empty, got %d", q.Len())
	}
}

func TestFIFOOrderForSamePriority(t *testing.T) {
	q := NewPriorityJobQueue(10)

	baseTime := time.Now()
	j1 := &ValidationJob{RunID: "job-1", Priority: PriorityNormal, CreatedAt: baseTime}
	j2 := &ValidationJob{RunID: "job-2", Priority: PriorityNormal, CreatedAt: baseTime.Add(10 * time.Millisecond)}
	j3 := &ValidationJob{RunID: "job-3", Priority: PriorityNormal, CreatedAt: baseTime.Add(20 * time.Millisecond)}

	_ = q.Push(j2)
	_ = q.Push(j1)
	_ = q.Push(j3)

	expectedOrder := []string{"job-1", "job-2", "job-3"}
	for _, expectedID := range expectedOrder {
		job, err := q.Pop(context.Background())
		if err != nil {
			t.Fatalf("unexpected Pop error: %v", err)
		}
		if job.RunID != expectedID {
			t.Fatalf("expected FIFO job %s, got %s", expectedID, job.RunID)
		}
	}
}

func TestDeduplication(t *testing.T) {
	q := NewPriorityJobQueue(10)

	j1 := &ValidationJob{RunID: "run-dup-1", Priority: PriorityNormal}
	j2 := &ValidationJob{RunID: "run-dup-1", Priority: PriorityEmergency}

	if err := q.Push(j1); err != nil {
		t.Fatalf("first push failed: %v", err)
	}

	err := q.Push(j2)
	if !errors.Is(err, ErrDuplicateJob) {
		t.Fatalf("expected ErrDuplicateJob, got %v", err)
	}

	if q.Len() != 1 {
		t.Fatalf("expected length 1, got %d", q.Len())
	}
}

func TestBoundedCapacity(t *testing.T) {
	q := NewPriorityJobQueue(2)

	_ = q.Push(&ValidationJob{RunID: "j1", Priority: PriorityNormal})
	_ = q.Push(&ValidationJob{RunID: "j2", Priority: PriorityNormal})

	err := q.Push(&ValidationJob{RunID: "j3", Priority: PriorityNormal})
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
}

func TestContextCancellation(t *testing.T) {
	q := NewPriorityJobQueue(5)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := q.Pop(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestRemoveAndGet(t *testing.T) {
	q := NewPriorityJobQueue(10)

	j1 := &ValidationJob{RunID: "j1", Priority: PriorityLow}
	j2 := &ValidationJob{RunID: "j2", Priority: PriorityEmergency}
	j3 := &ValidationJob{RunID: "j3", Priority: PriorityHigh}

	_ = q.Push(j1)
	_ = q.Push(j2)
	_ = q.Push(j3)

	job, found := q.Get("j2")
	if !found || job.RunID != "j2" {
		t.Fatalf("expected to find j2 via Get")
	}

	removed, err := q.Remove("j2")
	if err != nil || removed.RunID != "j2" {
		t.Fatalf("expected successful Remove of j2, got %v", err)
	}

	if q.Len() != 2 {
		t.Fatalf("expected length 2 after removal, got %d", q.Len())
	}

	// Next popped should be j3 (High) then j1 (Low)
	first, _ := q.Pop(context.Background())
	if first.RunID != "j3" {
		t.Fatalf("expected j3 next, got %s", first.RunID)
	}
}

func TestClose(t *testing.T) {
	q := NewPriorityJobQueue(10)

	const numWaiters = 5
	errs := make(chan error, numWaiters)
	for i := 0; i < numWaiters; i++ {
		go func() {
			_, err := q.Pop(context.Background())
			errs <- err
		}()
	}

	time.Sleep(20 * time.Millisecond)
	q.Close()

	for i := 0; i < numWaiters; i++ {
		select {
		case err := <-errs:
			if !errors.Is(err, ErrQueueClosed) {
				t.Fatalf("waiter %d: expected ErrQueueClosed, got %v", i, err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("waiter %d did not unblock on queue Close (deadlock)", i)
		}
	}

	// Subsequent push should also fail
	err := q.Push(&ValidationJob{RunID: "j_after_close"})
	if !errors.Is(err, ErrQueueClosed) {
		t.Fatalf("expected ErrQueueClosed on push, got %v", err)
	}
}

func TestConcurrentPushPopRace(t *testing.T) {
	q := NewPriorityJobQueue(500)
	var wg sync.WaitGroup

	numJobs := 100
	for i := 0; i < numJobs; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			priority := Priority(id % 4)
			_ = q.Push(&ValidationJob{
				RunID:    time.Now().Format(time.RFC3339Nano) + string(rune(id)),
				Priority: priority,
			})
		}(i)
	}

	consumed := 0
	var consumeMu sync.Mutex

	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
				job, err := q.Pop(ctx)
				cancel()
				if err != nil {
					return
				}
				if job != nil {
					consumeMu.Lock()
					consumed++
					consumeMu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
}
