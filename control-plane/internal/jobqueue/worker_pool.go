package jobqueue

import (
	"container/heap"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrPoolStopped = errors.New("worker pool is stopped")
	ErrNilHandler  = errors.New("job handler cannot be nil")
	ErrNilQueue    = errors.New("job queue cannot be nil")
)

// JobHandler executes an individual ValidationJob.
type JobHandler interface {
	HandleJob(ctx context.Context, job *ValidationJob) error
}

// JobHandlerFunc adapts a regular function to the JobHandler interface.
type JobHandlerFunc func(ctx context.Context, job *ValidationJob) error

func (f JobHandlerFunc) HandleJob(ctx context.Context, job *ValidationJob) error {
	return f(ctx, job)
}

// WorkerPoolConfig configures concurrency and throttling parameters of the WorkerPool.
type WorkerPoolConfig struct {
	NumWorkers int
	Queue      *PriorityJobQueue
	Limiter    *TargetLimiter
	Handler    JobHandler
	MaxBackoff time.Duration
}

// WorkerPoolMetrics captures empirical concurrency, throttling, and handler execution latencies.
type WorkerPoolMetrics struct {
	NumWorkers       int
	ActiveJobs       int64
	ProcessedJobs    int64
	FailedJobs       int64
	RateLimitedCount int64
	DeferredDepth    int
	AvgHandleTime    time.Duration
	MaxHandleTime    time.Duration
}

type deferredJob struct {
	job     *ValidationJob
	readyAt time.Time
	index   int
}

type deferredHeap []*deferredJob

func (h deferredHeap) Len() int           { return len(h) }
func (h deferredHeap) Less(i, j int) bool { return h[i].readyAt.Before(h[j].readyAt) }
func (h deferredHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *deferredHeap) Push(x any) {
	item, ok := x.(*deferredJob)
	if !ok {
		return
	}
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *deferredHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

// WorkerPool manages a bounded set of worker goroutines consuming jobs from PriorityJobQueue,
// enforcing non-blocking per-subnet rate limiting without head-of-line stalling and graceful draining on shutdown.
type WorkerPool struct {
	cfg        WorkerPoolConfig
	workChan   chan *ValidationJob
	wg         sync.WaitGroup
	ctx        context.Context
	cancel     context.CancelFunc
	stopOnce   sync.Once
	activeJobs atomic.Int64
	started    atomic.Bool
	stopped    atomic.Bool

	cooldownMu   sync.Mutex
	cooldownPQ   deferredHeap
	cooldownWake chan struct{}

	processedJobs    atomic.Int64
	failedJobs       atomic.Int64
	rateLimitedCount atomic.Int64
	totalHandleNs    atomic.Int64
	maxHandleNs      atomic.Int64
}

// NewWorkerPool creates a new WorkerPool from the specified configuration.
func NewWorkerPool(cfg WorkerPoolConfig) (*WorkerPool, error) {
	if cfg.Queue == nil {
		return nil, ErrNilQueue
	}
	if cfg.Handler == nil {
		return nil, ErrNilHandler
	}
	if cfg.NumWorkers <= 0 {
		cfg.NumWorkers = 16
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 500 * time.Millisecond
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &WorkerPool{
		cfg:          cfg,
		workChan:     make(chan *ValidationJob, cfg.NumWorkers),
		ctx:          ctx,
		cancel:       cancel,
		cooldownPQ:   make(deferredHeap, 0),
		cooldownWake: make(chan struct{}, 1),
	}
	heap.Init(&p.cooldownPQ)
	return p, nil
}

// Start launches worker goroutines, the non-blocking dispatcher loop, and the subnet cooldown scheduler.
func (p *WorkerPool) Start() {
	if !p.started.CompareAndSwap(false, true) {
		return
	}

	for i := 0; i < p.cfg.NumWorkers; i++ {
		p.wg.Add(1)
		go p.workerLoop()
	}

	p.wg.Add(1)
	go p.cooldownLoop()

	p.wg.Add(1)
	go p.dispatcherLoop()
}

func (p *WorkerPool) scheduleDeferred(job *ValidationJob, readyAt time.Time) {
	p.cooldownMu.Lock()
	heap.Push(&p.cooldownPQ, &deferredJob{
		job:     job,
		readyAt: readyAt,
	})
	p.cooldownMu.Unlock()

	select {
	case p.cooldownWake <- struct{}{}:
	default:
	}
}

// cooldownLoop re-enqueues rate-limited jobs once their subnet cooldown expires,
// keeping dispatcherLoop completely free of Head-of-Line (HoL) blocking sleeps.
func (p *WorkerPool) cooldownLoop() {
	defer p.wg.Done()

	var timer *time.Timer
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
	defer stopTimer()

	for {
		if p.ctx.Err() != nil {
			return
		}

		var due []*ValidationJob
		var wait time.Duration
		hasPending := false

		now := time.Now()
		p.cooldownMu.Lock()
		for len(p.cooldownPQ) > 0 && !p.cooldownPQ[0].readyAt.After(now) {
			raw := heap.Pop(&p.cooldownPQ)
			if dj, ok := raw.(*deferredJob); ok && dj.job != nil {
				due = append(due, dj.job)
			}
		}
		if len(p.cooldownPQ) > 0 {
			hasPending = true
			wait = p.cooldownPQ[0].readyAt.Sub(now)
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
		}
		p.cooldownMu.Unlock()

		for _, job := range due {
			if p.ctx.Err() != nil {
				return
			}
			err := p.cfg.Queue.Push(job)
			if err != nil {
				if errors.Is(err, ErrQueueFull) {
					// Queue is saturated by other work: retry shortly without dropping the job.
					p.scheduleDeferred(job, time.Now().Add(5*time.Millisecond))
					continue
				}
				// ErrQueueClosed or shutdown
				return
			}
		}

		if len(due) > 0 {
			continue
		}

		if !hasPending {
			select {
			case <-p.ctx.Done():
				return
			case <-p.cooldownWake:
				continue
			}
		}

		stopTimer()
		if timer == nil {
			timer = time.NewTimer(wait)
		} else {
			timer.Reset(wait)
		}

		select {
		case <-p.ctx.Done():
			return
		case <-timer.C:
		case <-p.cooldownWake:
		}
	}
}

// dispatcherLoop pulls jobs from PriorityJobQueue, checks subnet rate limits without blocking
// unrelated subnets, and submits ready jobs to the bounded worker channel.
func (p *WorkerPool) dispatcherLoop() {
	defer p.wg.Done()
	defer close(p.workChan)

	for {
		select {
		case <-p.ctx.Done():
			return
		default:
		}

		job, err := p.cfg.Queue.Pop(p.ctx)
		if err != nil {
			return
		}
		if job == nil {
			continue
		}

		// Check subnet rate limiter if configured
		if p.cfg.Limiter != nil && job.TargetIP != "" {
			ip := net.ParseIP(job.TargetIP)
			if ip != nil && !p.cfg.Limiter.Allow(ip) {
				retryAfter := p.cfg.Limiter.RetryAfter(ip)
				if retryAfter <= 0 {
					retryAfter = 5 * time.Millisecond
				}
				if retryAfter > p.cfg.MaxBackoff {
					retryAfter = p.cfg.MaxBackoff
				}
				p.rateLimitedCount.Add(1)
				p.scheduleDeferred(job, time.Now().Add(retryAfter))
				continue
			}
		}

		// Dispatch job to bounded worker channel with backpressure
		select {
		case <-p.ctx.Done():
			_ = p.cfg.Queue.Push(job)
			return
		case p.workChan <- job:
		}
	}
}

// workerLoop executes validation jobs received from workChan.
func (p *WorkerPool) workerLoop() {
	defer p.wg.Done()

	for job := range p.workChan {
		p.activeJobs.Add(1)
		p.executeJob(job)
		p.activeJobs.Add(-1)
	}
}

func (p *WorkerPool) executeJob(job *ValidationJob) {
	jobCtx := p.ctx
	var cancel context.CancelFunc
	if job.Timeout > 0 {
		jobCtx, cancel = context.WithTimeout(p.ctx, job.Timeout)
		defer cancel()
	}

	start := time.Now()
	err := p.cfg.Handler.HandleJob(jobCtx, job)
	durNs := time.Since(start).Nanoseconds()
	if durNs < 0 {
		durNs = 0
	}

	p.processedJobs.Add(1)
	if err != nil {
		p.failedJobs.Add(1)
	}
	p.totalHandleNs.Add(durNs)
	for {
		prev := p.maxHandleNs.Load()
		if durNs <= prev || p.maxHandleNs.CompareAndSwap(prev, durNs) {
			break
		}
	}
}

// Stop initiates a graceful drain: stops the dispatcher and cooldown scheduler, closes workChan,
// and waits for all active workers to complete.
func (p *WorkerPool) Stop() {
	p.stopOnce.Do(func() {
		p.stopped.Store(true)
		p.cancel()
		p.cfg.Queue.Close()
		p.wg.Wait()
	})
}

// ActiveJobs returns the number of currently running worker jobs.
func (p *WorkerPool) ActiveJobs() int64 {
	return p.activeJobs.Load()
}

// IsStopped returns whether the pool has been shut down.
func (p *WorkerPool) IsStopped() bool {
	return p.stopped.Load()
}

// Metrics returns an empirical snapshot of WorkerPool throughput, rate-limit deferrals, and handler timing.
func (p *WorkerPool) Metrics() WorkerPoolMetrics {
	p.cooldownMu.Lock()
	defDepth := len(p.cooldownPQ)
	p.cooldownMu.Unlock()

	proc := p.processedJobs.Load()
	totalNs := p.totalHandleNs.Load()
	var avgHandle time.Duration
	if proc > 0 {
		avgHandle = time.Duration(totalNs / proc)
	}
	return WorkerPoolMetrics{
		NumWorkers:       p.cfg.NumWorkers,
		ActiveJobs:       p.activeJobs.Load(),
		ProcessedJobs:    proc,
		FailedJobs:       p.failedJobs.Load(),
		RateLimitedCount: p.rateLimitedCount.Load(),
		DeferredDepth:    defDepth,
		AvgHandleTime:    avgHandle,
		MaxHandleTime:    time.Duration(p.maxHandleNs.Load()),
	}
}
