package jobqueue

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrQueueFull     = errors.New("job queue is full")
	ErrDuplicateJob  = errors.New("job with this run ID is already in queue")
	ErrQueueClosed   = errors.New("job queue is closed")
	ErrJobNotFound   = errors.New("job not found in queue")
	ErrNilJob        = errors.New("validation job cannot be nil")
	ErrEmptyRunID    = errors.New("run ID cannot be empty")
)

// Priority represents the urgency of a validation job.
// Smaller numeric values indicate higher urgency.
type Priority int

const (
	PriorityEmergency Priority = 0
	PriorityHigh      Priority = 1
	PriorityNormal    Priority = 2
	PriorityLow       Priority = 3
)

func (p Priority) String() string {
	switch p {
	case PriorityEmergency:
		return "EMERGENCY"
	case PriorityHigh:
		return "HIGH"
	case PriorityNormal:
		return "NORMAL"
	case PriorityLow:
		return "LOW"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", p)
	}
}

// ValidationJob models an atomic validation task queued for worker execution.
type ValidationJob struct {
	RunID            string
	CampaignID       string
	TargetID         string
	ScopeID          string
	TargetIP         string
	PluginID         string
	Priority         Priority
	SignedScopeToken []byte
	Payload          []byte
	Parameters       map[string]string
	Timeout          time.Duration
	CreatedAt        time.Time

	// index maintains position in the internal priority heap
	index int
}

// priorityHeap implements container/heap.Interface for *ValidationJob min-heap.
type priorityHeap []*ValidationJob

func (h priorityHeap) Len() int { return len(h) }

func (h priorityHeap) Less(i, j int) bool {
	if h[i].Priority != h[j].Priority {
		return h[i].Priority < h[j].Priority
	}
	// Tie-breaker: earlier creation time gets processed first (FIFO for same priority)
	return h[i].CreatedAt.Before(h[j].CreatedAt)
}

func (h priorityHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *priorityHeap) Push(x any) {
	n := len(*h)
	item, ok := x.(*ValidationJob)
	if !ok {
		return
	}
	item.index = n
	*h = append(*h, item)
}

func (h *priorityHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[0 : n-1]
	return item
}

// PriorityJobQueue provides a thread-safe, bounded, minimum-heap priority job queue
// with O(1) deduplication by RunID and cancellable Pop operations.
type PriorityJobQueue struct {
	mu         sync.Mutex
	pq         priorityHeap
	jobMap     map[string]*ValidationJob
	capacity   int
	notifyChan chan struct{}
	closed     bool
}

// NewPriorityJobQueue constructs a new PriorityJobQueue with bounded capacity.
func NewPriorityJobQueue(capacity int) *PriorityJobQueue {
	if capacity <= 0 {
		capacity = 1000
	}
	q := &PriorityJobQueue{
		pq:         make(priorityHeap, 0),
		jobMap:     make(map[string]*ValidationJob),
		capacity:   capacity,
		notifyChan: make(chan struct{}, 1),
	}
	heap.Init(&q.pq)
	return q
}

// Push adds a new job to the priority queue.
// It fails-fast if queue capacity is exceeded or if a job with the same RunID already exists.
func (q *PriorityJobQueue) Push(job *ValidationJob) error {
	if job == nil {
		return ErrNilJob
	}
	if job.RunID == "" {
		return ErrEmptyRunID
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return ErrQueueClosed
	}

	if _, exists := q.jobMap[job.RunID]; exists {
		return ErrDuplicateJob
	}

	if len(q.pq) >= q.capacity {
		return ErrQueueFull
	}

	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now()
	}

	q.jobMap[job.RunID] = job
	heap.Push(&q.pq, job)

	// Non-blocking notification to unblock waiting Pop callers
	select {
	case q.notifyChan <- struct{}{}:
	default:
	}

	return nil
}

// Pop extracts the highest-priority (lowest priority enum value) job from the queue.
// If the queue is empty, it blocks until a job becomes available, the context is cancelled,
// or the queue is closed.
func (q *PriorityJobQueue) Pop(ctx context.Context) (*ValidationJob, error) {
	for {
		q.mu.Lock()
		if q.closed && len(q.pq) == 0 {
			q.mu.Unlock()
			return nil, ErrQueueClosed
		}

		if len(q.pq) > 0 {
			raw := heap.Pop(&q.pq)
			job, ok := raw.(*ValidationJob)
			if !ok {
				q.mu.Unlock()
				continue
			}
			delete(q.jobMap, job.RunID)
			q.mu.Unlock()
			return job, nil
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case _, ok := <-q.notifyChan:
			if !ok {
				// Channel closed: loop back to check queue under mutex and return ErrQueueClosed
				continue
			}
		}
	}
}

// TryPop attempts to pop the highest-priority job without blocking.
// Returns nil, nil if the queue is currently empty.
func (q *PriorityJobQueue) TryPop() (*ValidationJob, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed && len(q.pq) == 0 {
		return nil, ErrQueueClosed
	}

	if len(q.pq) == 0 {
		return nil, nil
	}

	raw := heap.Pop(&q.pq)
	job, ok := raw.(*ValidationJob)
	if !ok {
		return nil, nil
	}
	delete(q.jobMap, job.RunID)
	return job, nil
}

// Remove removes a queued job by RunID in O(log N) time.
func (q *PriorityJobQueue) Remove(runID string) (*ValidationJob, error) {
	if runID == "" {
		return nil, ErrEmptyRunID
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	job, exists := q.jobMap[runID]
	if !exists {
		return nil, ErrJobNotFound
	}

	delete(q.jobMap, runID)
	raw := heap.Remove(&q.pq, job.index)
	removed, ok := raw.(*ValidationJob)
	if !ok {
		return nil, ErrJobNotFound
	}
	return removed, nil
}

// Get returns the job with the specified RunID in O(1) time without removing it.
func (q *PriorityJobQueue) Get(runID string) (*ValidationJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	job, exists := q.jobMap[runID]
	return job, exists
}

// Len returns the current count of queued jobs.
func (q *PriorityJobQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pq)
}

// Capacity returns the maximum capacity of the queue.
func (q *PriorityJobQueue) Capacity() int {
	return q.capacity
}

// Close closes the queue and unblocks all pending Pop callers.
func (q *PriorityJobQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return
	}
	q.closed = true

	// Broadcast wake-up to all waiting Pop callers
	close(q.notifyChan)
}
