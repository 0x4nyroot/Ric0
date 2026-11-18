package jobqueue_test

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/jobqueue"
)

// TestWorkerPool_NoHeadOfLineBlockingAcrossSubnets empirically verifies that saturating one
// /24 subnet under TargetLimiter backpressure does NOT stall dispatch for unrelated subnets.
func TestWorkerPool_NoHeadOfLineBlockingAcrossSubnets(t *testing.T) {
	queue := jobqueue.NewPriorityJobQueue(200)
	// Very strict subnet rate limit: 1 burst token, 2 tokens/sec (500ms refill)
	limiter := jobqueue.NewTargetLimiter(1.0, 2.0)

	var fastDone atomic.Int64
	var throttledDone atomic.Int64
	fastCh := make(chan time.Duration, 20)
	submittedAt := time.Now()

	handler := jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
		if job.CampaignID == "camp-fast" {
			fastDone.Add(1)
			fastCh <- time.Since(submittedAt)
		} else {
			throttledDone.Add(1)
		}
		return nil
	})

	pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: 16,
		Queue:      queue,
		Limiter:    limiter,
		Handler:    handler,
		MaxBackoff: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorkerPool failed: %v", err)
	}

	// Enqueue 6 jobs on the SAME saturated subnet with PriorityHigh first
	for i := 0; i < 6; i++ {
		if err := queue.Push(&jobqueue.ValidationJob{
			RunID:      fmt.Sprintf("throttled-%02d", i),
			CampaignID: "camp-throttled",
			TargetIP:   fmt.Sprintf("10.10.1.%d", i+1),
			Priority:   jobqueue.PriorityHigh,
		}); err != nil {
			t.Fatalf("push throttled job %d failed: %v", i, err)
		}
	}

	// Enqueue 10 jobs on 10 distinct healthy subnets with lower priority behind them
	for i := 0; i < 10; i++ {
		if err := queue.Push(&jobqueue.ValidationJob{
			RunID:      fmt.Sprintf("fast-%02d", i),
			CampaignID: "camp-fast",
			TargetIP:   fmt.Sprintf("10.99.%d.10", i+1),
			Priority:   jobqueue.PriorityNormal,
		}); err != nil {
			t.Fatalf("push fast job %d failed: %v", i, err)
		}
	}

	submittedAt = time.Now()
	pool.Start()
	defer pool.Stop()

	// All 10 unrelated-subnet jobs MUST finish long before the throttled subnet finishes draining (>= 2.0s)
	deadline := time.Now().Add(200 * time.Millisecond)
	for fastDone.Load() < 10 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	fastElapsed := time.Since(submittedAt)

	if fastDone.Load() != 10 {
		t.Fatalf("HoL BLOCKING DETECTED: only %d/10 healthy-subnet jobs finished within 200ms while throttled subnet had %d pending",
			fastDone.Load(), 6-throttledDone.Load())
	}
	if fastElapsed > 150*time.Millisecond {
		t.Fatalf("healthy-subnet completion latency too high (%v), expected <150ms", fastElapsed)
	}

	t.Logf("No HoL Blocking verified: 10 healthy-subnet jobs finished in %v while throttled subnet processed %d/6 so far",
		fastElapsed, throttledDone.Load())
}

// TestJobQueue_Scale500AgentsConcurrentDispatch stresses PriorityJobQueue + TargetLimiter + WorkerPool
// with 500 concurrent producers submitting 2,500 validation jobs across 100 /24 subnets.
// Separates internal queue wait latency from handler execution latency per GEMINI.md Rule 2.
func TestJobQueue_Scale500AgentsConcurrentDispatch(t *testing.T) {
	initialGoroutines := runtime.NumGoroutine()

	const numAgents = 500
	const jobsPerAgent = 5
	const totalJobs = numAgents * jobsPerAgent
	const numWorkers = 64

	queue := jobqueue.NewPriorityJobQueue(totalJobs + 256)
	limiter := jobqueue.NewTargetLimiter(50.0, 500.0)

	var processed atomic.Int64
	var handleLatenciesMu sync.Mutex
	handleLatencies := make([]time.Duration, 0, totalJobs)

	handler := jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
		start := time.Now()
		// Simulate lightweight orchestration step without sleeping long
		if len(job.Payload) == 0 {
			return fmt.Errorf("empty payload")
		}
		dur := time.Since(start)
		handleLatenciesMu.Lock()
		handleLatencies = append(handleLatencies, dur)
		handleLatenciesMu.Unlock()
		processed.Add(1)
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
		t.Fatalf("NewWorkerPool failed: %v", err)
	}

	pool.Start()

	startGate := make(chan struct{})
	var submitWg sync.WaitGroup
	submitWg.Add(numAgents)

	priorities := []jobqueue.Priority{
		jobqueue.PriorityEmergency,
		jobqueue.PriorityHigh,
		jobqueue.PriorityNormal,
		jobqueue.PriorityLow,
	}

	tStart := time.Now()
	for a := 0; a < numAgents; a++ {
		agentID := a
		go func() {
			defer submitWg.Done()
			<-startGate
			subnet := (agentID % 100) + 1
			host := (agentID / 100) + 10
			targetIP := fmt.Sprintf("10.%d.%d.%d", (subnet/250)+1, subnet%250, host)

			for j := 0; j < jobsPerAgent; j++ {
				job := &jobqueue.ValidationJob{
					RunID:      fmt.Sprintf("scale-500-a%03d-j%02d", agentID, j),
					CampaignID: "camp-scale-500",
					TargetID:   fmt.Sprintf("target-%03d", agentID),
					ScopeID:    "scope-scale-500",
					TargetIP:   targetIP,
					PluginID:   "plugin-mitre-t1082",
					Priority:   priorities[(agentID+j)%len(priorities)],
					Payload:    []byte(`{"probe":"t1082"}`),
					Timeout:    5 * time.Second,
					CreatedAt:  time.Now(),
				}
				if err := queue.Push(job); err != nil {
					t.Errorf("agent %d job %d push failed: %v", agentID, j, err)
				}
			}
		}()
	}

	close(startGate)
	submitWg.Wait()

	deadline := time.Now().Add(15 * time.Second)
	for processed.Load() < int64(totalJobs) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	totalElapsed := time.Since(tStart)

	pool.Stop()

	if processed.Load() != int64(totalJobs) {
		t.Fatalf("processed %d/%d jobs before deadline (queueDepth=%d)",
			processed.Load(), totalJobs, queue.Len())
	}

	qMetrics := queue.Metrics()
	pMetrics := pool.Metrics()

	handleLatenciesMu.Lock()
	sort.Slice(handleLatencies, func(i, j int) bool { return handleLatencies[i] < handleLatencies[j] })
	p95Handle := handleLatencies[len(handleLatencies)*95/100]
	p99Handle := handleLatencies[len(handleLatencies)*99/100]
	handleLatenciesMu.Unlock()

	opsPerSec := float64(totalJobs) / totalElapsed.Seconds()

	t.Logf("=== JobQueue 500-Agent Scale Test (N=%d jobs, %d workers) ===", totalJobs, numWorkers)
	t.Logf("  Total Duration       : %v", totalElapsed)
	t.Logf("  Throughput (N / T)   : %.2f jobs/sec", opsPerSec)
	t.Logf("  Queue Enqueued/Deq   : %d / %d (RejectedFull=%d, Dup=%d)",
		qMetrics.Enqueued, qMetrics.Dequeued, qMetrics.RejectedFull, qMetrics.RejectedDuplicate)
	t.Logf("  Internal Queue Wait  : Avg=%v, Max=%v", qMetrics.AvgQueueWait, qMetrics.MaxQueueWait)
	t.Logf("  Handler Execution    : Avg=%v, P95=%v, P99=%v, Max=%v",
		pMetrics.AvgHandleTime, p95Handle, p99Handle, pMetrics.MaxHandleTime)
	t.Logf("  Rate-Limit Deferrals : %d (RemainingDeferred=%d)", pMetrics.RateLimitedCount, pMetrics.DeferredDepth)

	// Verify zero goroutine leaks
	time.Sleep(50 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+2 {
		t.Errorf("goroutine leak detected: initial=%d, final=%d", initialGoroutines, finalGoroutines)
	}
}

func BenchmarkPriorityJobQueue_PushPop(b *testing.B) {
	for _, depth := range []int{100, 500} {
		b.Run(fmt.Sprintf("Preloaded_%d", depth), func(b *testing.B) {
			q := jobqueue.NewPriorityJobQueue(depth + 1024)
			for i := 0; i < depth; i++ {
				_ = q.Push(&jobqueue.ValidationJob{
					RunID:    fmt.Sprintf("seed-%d", i),
					Priority: jobqueue.Priority(i % 4),
				})
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				job := &jobqueue.ValidationJob{
					RunID:    fmt.Sprintf("bench-%d", i),
					Priority: jobqueue.Priority(i % 4),
				}
				if err := q.Push(job); err != nil {
					b.Fatalf("push failed: %v", err)
				}
				popped, err := q.TryPop()
				if err != nil || popped == nil {
					b.Fatalf("trypop failed: %v", err)
				}
			}
		})
	}
}

func BenchmarkTargetLimiter_Allow_500Subnets(b *testing.B) {
	limiter := jobqueue.NewTargetLimiter(1000.0, 100000.0)
	ips := make([]net.IP, 500)
	for i := range ips {
		ips[i] = net.ParseIP(fmt.Sprintf("10.%d.%d.1", (i/250)+1, (i%250)+1))
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			_ = limiter.Allow(ips[i%len(ips)])
			i++
		}
	})
}

func BenchmarkWorkerPool_Throughput(b *testing.B) {
	for _, workers := range []int{16, 64} {
		b.Run(fmt.Sprintf("Workers_%d", workers), func(b *testing.B) {
			q := jobqueue.NewPriorityJobQueue(b.N + 1024)
			limiter := jobqueue.NewTargetLimiter(100000.0, 1000000.0)
			var done atomic.Int64
			pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
				NumWorkers: workers,
				Queue:      q,
				Limiter:    limiter,
				Handler: jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
					done.Add(1)
					return nil
				}),
			})
			if err != nil {
				b.Fatalf("NewWorkerPool failed: %v", err)
			}
			pool.Start()
			defer pool.Stop()

			jobs := make([]*jobqueue.ValidationJob, b.N)
			for i := 0; i < b.N; i++ {
				jobs[i] = &jobqueue.ValidationJob{
					RunID:    fmt.Sprintf("wp-bench-%d", i),
					TargetIP: fmt.Sprintf("10.%d.%d.1", (i/250)%250+1, (i%250)+1),
					Priority: jobqueue.Priority(i % 4),
				}
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = q.Push(jobs[i])
			}
			for done.Load() < int64(b.N) {
				runtime.Gosched()
			}
			b.StopTimer()
		})
	}
}
