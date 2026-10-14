package jobqueue

import (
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

// WorkerPool manages a bounded set of worker goroutines consuming jobs from PriorityJobQueue,
// enforcing subnet rate limiting with backpressure and graceful draining on shutdown.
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

	return &WorkerPool{
		cfg:      cfg,
		workChan: make(chan *ValidationJob, cfg.NumWorkers),
		ctx:      ctx,
		cancel:   cancel,
	}, nil
}

// Start launches worker goroutines and the dispatcher loop.
func (p *WorkerPool) Start() {
	if !p.started.CompareAndSwap(false, true) {
		return
	}

	// 1. Start worker goroutines
	for i := 0; i < p.cfg.NumWorkers; i++ {
		p.wg.Add(1)
		go p.workerLoop()
	}

	// 2. Start dispatcher goroutine
	p.wg.Add(1)
	go p.dispatcherLoop()
}

// dispatcherLoop pulls jobs from PriorityJobQueue, checks subnet rate limits,
// and submits them to the bounded worker channel.
func (p *WorkerPool) dispatcherLoop() {
	defer p.wg.Done()
	defer close(p.workChan)

	backoff := 5 * time.Millisecond

	for {
		select {
		case <-p.ctx.Done():
			return
		default:
		}

		job, err := p.cfg.Queue.Pop(p.ctx)
		if err != nil {
			// Context canceled or queue closed
			return
		}
		if job == nil {
			continue
		}

		// Check subnet rate limiter if configured
		if p.cfg.Limiter != nil && job.TargetIP != "" {
			ip := net.ParseIP(job.TargetIP)
			if ip != nil {
				for !p.cfg.Limiter.Allow(ip) {
					// Subnet is saturated; calculate backoff wait
					retryAfter := p.cfg.Limiter.RetryAfter(ip)
					if retryAfter <= 0 || retryAfter > p.cfg.MaxBackoff {
						retryAfter = backoff
						backoff *= 2
						if backoff > p.cfg.MaxBackoff {
							backoff = p.cfg.MaxBackoff
						}
					}

					select {
					case <-p.ctx.Done():
						// On shutdown, attempt to re-enqueue job or drain
						_ = p.cfg.Queue.Push(job)
						return
					case <-time.After(retryAfter):
					}
				}
				// Reset exponential backoff after successful rate check
				backoff = 5 * time.Millisecond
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

	_ = p.cfg.Handler.HandleJob(jobCtx, job)
}

// Stop initiates a graceful drain: stops the dispatcher, closes workChan,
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
