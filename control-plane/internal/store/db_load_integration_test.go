//go:build integration

package store_test

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

// TestIntegration_Port5099_ScaleAndIOBottlenecks empirically stresses a live PostgreSQL instance
// strictly on Port 5099 across 200 concurrent agent workers, comparing pool_max_conns=25 vs 64
// and measuring pg_advisory_xact_lock serialization on audit_ledger.
func TestIntegration_Port5099_ScaleAndIOBottlenecks(t *testing.T) {
	// Reset schema once via SetupTestDB, then test pool sizes explicitly on Port 5099
	initPool, initCleanup := SetupTestDB(t)
	initPool.Close()
	initCleanup()

	baseCfg := getTestConfig()
	ctx := context.Background()

	for _, maxConns := range []int32{25, 64} {
		cfg := baseCfg
		cfg.PoolMaxConns = maxConns
		pool, err := store.NewPostgresPool(ctx, cfg)
		if err != nil {
			t.Fatalf("NewPostgresPool(max=%d) failed on Port 5099: %v", maxConns, err)
		}

		repos := repository.NewRepositories(pool)
		ws, err := repos.Workspaces.Create(ctx, fmt.Sprintf("scale-ws-%d-%d", maxConns, time.Now().UnixNano()), "Scale Lab")
		if err != nil {
			pool.Close()
			t.Fatalf("create workspace: %v", err)
		}
		sc, err := repos.Scopes.Create(ctx, &store.Scope{
			WorkspaceID:    ws.ID,
			Name:           "scale-scope",
			AllowedCIDRs:   []string{"10.0.0.0/8"},
			BlacklistedIPs: []string{},
			WindowStart:    time.Now().Add(-1 * time.Hour),
			WindowEnd:      time.Now().Add(24 * time.Hour),
			SigningPubkey:  "scale-pubkey",
		})
		if err != nil {
			pool.Close()
			t.Fatalf("create scope: %v", err)
		}
		tgt, err := repos.Targets.Create(ctx, &store.Target{
			ScopeID:   sc.ID,
			IPAddress: net.ParseIP("10.10.0.10"),
			Hostname:  "scale-host",
			OSType:    "linux",
			Arch:      "x86_64",
		})
		if err != nil {
			pool.Close()
			t.Fatalf("create target: %v", err)
		}
		camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
			WorkspaceID:  ws.ID,
			Name:         fmt.Sprintf("scale-camp-%d", maxConns),
			MitreProfile: "T1082",
			Status:       store.CampaignStatusActive,
		})
		if err != nil {
			pool.Close()
			t.Fatalf("create campaign: %v", err)
		}

		const workers = 200
		latencies := make([]time.Duration, workers)
		runIDs := make([]string, workers)
		var errs atomic.Int64
		var wg sync.WaitGroup
		wg.Add(workers)
		gate := make(chan struct{})

		start := time.Now()
		for i := 0; i < workers; i++ {
			idx := i
			go func() {
				defer wg.Done()
				<-gate
				t0 := time.Now()
				opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()

				run, err := repos.ValidationRuns.Create(opCtx, &store.ValidationRun{
					CampaignID:   camp.ID,
					TargetID:     tgt.ID,
					PluginID:     "plugin-mitre-t1082",
					CurrentState: statemachine.StatePending,
				})
				if err != nil {
					errs.Add(1)
					return
				}
				runIDs[idx] = run.ID

				for _, tr := range [][2]statemachine.State{
					{statemachine.StatePending, statemachine.StateScopeValidating},
					{statemachine.StateScopeValidating, statemachine.StateQueued},
					{statemachine.StateQueued, statemachine.StateDispatched},
					{statemachine.StateDispatched, statemachine.StateRunning},
					{statemachine.StateRunning, statemachine.StateEvidenceCollected},
					{statemachine.StateEvidenceCollected, statemachine.StateCleanupOrdered},
					{statemachine.StateCleanupOrdered, statemachine.StateCompleted},
				} {
					if err := repos.ValidationRuns.UpdateState(opCtx, run.ID, tr[0], tr[1]); err != nil {
						errs.Add(1)
						return
					}
				}

				if _, err := repos.Evidence.Create(opCtx, &store.EvidenceArtifact{
					RunID:        run.ID,
					ArtifactType: "execution_evidence",
					ObjectKey:    fmt.Sprintf("runs/%s/evidence_%d.bin", run.ID, idx),
					SizeBytes:    4096,
					S3ETag:       fmt.Sprintf("etag-%d-%d", maxConns, idx),
					SHA256Digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				}); err != nil {
					errs.Add(1)
					return
				}
				latencies[idx] = time.Since(t0)
			}()
		}
		close(gate)
		wg.Wait()
		rowElapsed := time.Since(start)
		rowStats := store.SnapshotPoolStats(pool)

		if errs.Load() != 0 {
			pool.Close()
			t.Fatalf("live Port 5099 row burst (maxConns=%d) had %d errors", maxConns, errs.Load())
		}

		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		t.Logf("Live PostgreSQL Port 5099 Row Burst (maxConns=%d, N=%d): total=%v (%.1f runs/s) P50=%v P95=%v P99=%v | Acquire=%d EmptyAcquire=%d AcquireWait=%v",
			maxConns, workers, rowElapsed, float64(workers)/rowElapsed.Seconds(),
			latencies[workers*50/100], latencies[workers*95/100], latencies[workers*99/100],
			rowStats.AcquireCount, rowStats.EmptyAcquireCount, rowStats.AcquireDuration)

		// Phase 2: Measure serialized pg_advisory_xact_lock audit_ledger bottleneck on live Port 5099
		ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
		ledgerLats := make([]time.Duration, workers)
		var lWg sync.WaitGroup
		lWg.Add(workers)
		lGate := make(chan struct{})
		lStart := time.Now()
		for i := 0; i < workers; i++ {
			idx := i
			go func() {
				defer lWg.Done()
				<-lGate
				t0 := time.Now()
				payload := fmt.Sprintf("s3://rric00-evidence-vault/runs/%s/evidence_%d.bin", runIDs[idx], idx)
				if _, err := ledgerSvc.RecordAttestedEvent(
					ctx, runIDs[idx], "EVIDENCE_CAPTURED",
					"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
					&payload, "", "",
				); err != nil {
					errs.Add(1)
					return
				}
				ledgerLats[idx] = time.Since(t0)
			}()
		}
		close(lGate)
		lWg.Wait()
		ledgerElapsed := time.Since(lStart)

		if errs.Load() != 0 {
			pool.Close()
			t.Fatalf("live Port 5099 ledger burst had %d errors", errs.Load())
		}
		if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
			pool.Close()
			t.Fatalf("VerifyFullChain failed on live Port 5099: %v", err)
		}

		sort.Slice(ledgerLats, func(i, j int) bool { return ledgerLats[i] < ledgerLats[j] })
		finalStats := store.SnapshotPoolStats(pool)
		t.Logf("Live PostgreSQL Port 5099 AuditLedger Burst (maxConns=%d, N=%d): total=%v (%.1f blocks/s) P50=%v P95=%v P99=%v | AcquiredConns=%d",
			maxConns, workers, ledgerElapsed, float64(workers)/ledgerElapsed.Seconds(),
			ledgerLats[workers*50/100], ledgerLats[workers*95/100], ledgerLats[workers*99/100],
			finalStats.AcquiredConns)

		if finalStats.AcquiredConns != 0 {
			pool.Close()
			t.Fatalf("connection leak detected on Port 5099 pool: AcquiredConns=%d", finalStats.AcquiredConns)
		}
		pool.Close()
	}
}
