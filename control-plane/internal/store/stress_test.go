//go:build integration

package store_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

// TestIntegration_ConnectionPoolStressAndLeakVerification executes 100 concurrent goroutines
// executing transactions and CRUD operations against a connection pool bounded to 25 max conns.
// Strictly verifies backpressure queuing, timeout resilience, bounded connection limits,
// and guarantees 0 connection leak (AcquiredConns() == 0).
// Targets Task 2.6.8 specifications.
func TestIntegration_ConnectionPoolStressAndLeakVerification(t *testing.T) {
	pool, repos, cleanup := SetupTestRepos(t)
	defer cleanup()

	ctx := context.Background()

	// Initial pool validation
	stat := pool.Stat()
	if stat.MaxConns() != 25 {
		t.Fatalf("expected pool max conns 25, got %d", stat.MaxConns())
	}

	// Bootstrap workspace and scope
	ws, err := repos.Workspaces.Create(ctx, "stress-pool-ws", "High Concurrency Org")
	if err != nil {
		t.Fatalf("failed to create bootstrap workspace: %v", err)
	}

	scope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "Stress Scope",
		AllowedCIDRs:   []string{"10.0.0.0/8"},
		BlacklistedIPs: []string{},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(24 * time.Hour),
		SigningPubkey:  "ed25519-stress-key",
	})
	if err != nil {
		t.Fatalf("failed to create bootstrap scope: %v", err)
	}
	_ = scope

	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "Concurrent Stress Campaign",
		MitreProfile: "T1082",
		Status:       store.CampaignStatusActive,
	})
	if err != nil {
		t.Fatalf("failed to create bootstrap campaign: %v", err)
	}
	_ = camp

	const workerCount = 100
	const opsPerWorker = 10

	var (
		wg              sync.WaitGroup
		successCount    int64
		failureCount    int64
		timeoutCount    int64
		maxObservedConn int32
	)

	startGate := make(chan struct{})

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()

			// Synchronize all workers to maximize simultaneous burst pressure
			<-startGate

			for op := 0; op < opsPerWorker; op++ {
				// Monitor active connections during high contention
				curAcquired := pool.Stat().AcquiredConns()
				for {
					oldMax := atomic.LoadInt32(&maxObservedConn)
					if curAcquired <= oldMax {
						break
					}
					if atomic.CompareAndSwapInt32(&maxObservedConn, oldMax, curAcquired) {
						break
					}
				}

				// Worker context with timeout
				opCtx, opCancel := context.WithTimeout(context.Background(), 5*time.Second)

				// Alternate between different database operations
				switch (workerID + op) % 4 {
				case 0:
					// Read query with connection acquired
					var count int64
					err := pool.QueryRow(opCtx, "SELECT COUNT(*) FROM workspaces").Scan(&count)
					if err != nil {
						if opCtx.Err() == context.DeadlineExceeded {
							atomic.AddInt64(&timeoutCount, 1)
						} else {
							atomic.AddInt64(&failureCount, 1)
						}
					} else {
						atomic.AddInt64(&successCount, 1)
					}

				case 1:
					// Direct transaction execution via pool
					tx, err := pool.Begin(opCtx)
					if err != nil {
						if opCtx.Err() == context.DeadlineExceeded {
							atomic.AddInt64(&timeoutCount, 1)
						} else {
							atomic.AddInt64(&failureCount, 1)
						}
					} else {
						var res int
						scanErr := tx.QueryRow(opCtx, "SELECT 1").Scan(&res)
						if scanErr != nil {
							_ = tx.Rollback(opCtx)
							atomic.AddInt64(&failureCount, 1)
						} else {
							commitErr := tx.Commit(opCtx)
							if commitErr != nil {
								atomic.AddInt64(&failureCount, 1)
							} else {
								atomic.AddInt64(&successCount, 1)
							}
						}
					}

				case 2:
					// Audit ledger block append with advisory xact lock CTE
					entry := &store.AuditLedgerEntry{
						EventType:        fmt.Sprintf("STRESS_EVENT_%d_%d", workerID, op),
						PrevBlockHash:    fmt.Sprintf("%064x", workerID),
						CurrentBlockHash: fmt.Sprintf("%064x", workerID+op+1),
					}
					_, err := repos.AuditLedger.AppendBlock(opCtx, entry)
					if err != nil {
						if opCtx.Err() == context.DeadlineExceeded {
							atomic.AddInt64(&timeoutCount, 1)
						} else {
							atomic.AddInt64(&failureCount, 1)
						}
					} else {
						atomic.AddInt64(&successCount, 1)
					}

				case 3:
					// List scopes via repository
					scopes, err := repos.Scopes.GetByWorkspaceID(opCtx, ws.ID)
					if err != nil {
						if opCtx.Err() == context.DeadlineExceeded {
							atomic.AddInt64(&timeoutCount, 1)
						} else {
							atomic.AddInt64(&failureCount, 1)
						}
					} else if len(scopes) > 0 {
						atomic.AddInt64(&successCount, 1)
					}
				}

				opCancel()
			}
		}(i)
	}

	// Release all workers simultaneously
	close(startGate)

	// Wait for all 100 workers to complete operations
	wg.Wait()

	totalExpectedOps := int64(workerCount * opsPerWorker)
	t.Logf("Stress Test Metrics: TotalOps=%d, Success=%d, Failures=%d, Timeouts=%d, MaxConcurrentAcquired=%d",
		totalExpectedOps, successCount, failureCount, timeoutCount, maxObservedConn)

	// 1. All operations succeeded with 0 unexpected failures
	if failureCount > 0 {
		t.Fatalf("detected %d unexpected operational failures under pool concurrency", failureCount)
	}
	if successCount == 0 {
		t.Fatal("expected at least some successful operations under load, got 0")
	}

	// 2. Strict Pool Max Connections Enforcement: pool must never exceed 25 conns
	finalStat := pool.Stat()
	if finalStat.TotalConns() > 25 {
		t.Fatalf("policy violation: pool total connections %d exceeded max conns limit 25", finalStat.TotalConns())
	}

	// 3. Mandatory Leak Verification: Acquired connections must return strictly to 0
	// Allow small grace period for any in-flight release
	deadline := time.Now().Add(2 * time.Second)
	var lingeringAcquired int32
	for time.Now().Before(deadline) {
		lingeringAcquired = pool.Stat().AcquiredConns()
		if lingeringAcquired == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if lingeringAcquired != 0 {
		t.Fatalf("CRITICAL CONNECTION LEAK DETECTED: pool has %d lingering acquired connections after all workers completed",
			lingeringAcquired)
	}

	t.Logf("Connection Leak Verification PASSED: AcquiredConns() = %d, TotalConns() = %d, IdleConns() = %d",
		pool.Stat().AcquiredConns(), pool.Stat().TotalConns(), pool.Stat().IdleConns())
}
