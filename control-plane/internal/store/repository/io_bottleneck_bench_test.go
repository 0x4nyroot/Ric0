package repository_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

// calibratedContentionDB simulates PostgreSQL Port 5099 pgxpool bounding, per-row FOR UPDATE locks,
// and pg_advisory_xact_lock serialization under calibrated per-query I/O round-trip latency.
// NOTE: This is an explicit calibrated contention model (GEMINI.md Rule 1/2), not live PostgreSQL hardware I/O.
type calibratedContentionDB struct {
	maxConns  int32
	sem       chan struct{}
	simSQLRTT time.Duration

	activeConns atomic.Int32
	maxObserved atomic.Int32
	acquireCnt  atomic.Int64
	emptyAcqCnt atomic.Int64
	waitTotalNs atomic.Int64
	waitMaxNs   atomic.Int64
	rowSeq      atomic.Int64

	advisoryLock sync.Mutex
	rowMu        sync.Mutex
	rowLocks     map[string]*sync.Mutex

	stateMu   sync.Mutex
	runStates map[string]string
	ledgerSeq uint64
	ledger    []store.AuditLedgerEntry
}

func newCalibratedContentionDB(maxConns int32, simSQLRTT time.Duration) *calibratedContentionDB {
	if maxConns <= 0 {
		maxConns = store.DefaultDBPoolMaxConns
	}
	return &calibratedContentionDB{
		maxConns:  maxConns,
		sem:       make(chan struct{}, maxConns),
		simSQLRTT: simSQLRTT,
		rowLocks:  make(map[string]*sync.Mutex),
		runStates: make(map[string]string),
	}
}

func (db *calibratedContentionDB) rowLock(id string) *sync.Mutex {
	db.rowMu.Lock()
	defer db.rowMu.Unlock()
	m, ok := db.rowLocks[id]
	if !ok {
		m = &sync.Mutex{}
		db.rowLocks[id] = m
	}
	return m
}

func (db *calibratedContentionDB) acquireConn(ctx context.Context) error {
	db.acquireCnt.Add(1)
	select {
	case db.sem <- struct{}{}:
	default:
		// Pool is exhausted; record empty-acquire wait event (mirrors pgxpool.Stat.EmptyAcquireCount)
		db.emptyAcqCnt.Add(1)
		waitStart := time.Now()
		select {
		case db.sem <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		w := time.Since(waitStart).Nanoseconds()
		db.waitTotalNs.Add(w)
		for {
			prev := db.waitMaxNs.Load()
			if w <= prev || db.waitMaxNs.CompareAndSwap(prev, w) {
				break
			}
		}
	}
	cur := db.activeConns.Add(1)
	for {
		prev := db.maxObserved.Load()
		if cur <= prev || db.maxObserved.CompareAndSwap(prev, cur) {
			break
		}
	}
	return nil
}

func (db *calibratedContentionDB) releaseConn() {
	db.activeConns.Add(-1)
	<-db.sem
}

func (db *calibratedContentionDB) ioDelay(ctx context.Context) error {
	if db.simSQLRTT <= 0 {
		return nil
	}
	t := time.NewTimer(db.simSQLRTT)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (db *calibratedContentionDB) Begin(ctx context.Context) (pgx.Tx, error) {
	if err := db.acquireConn(ctx); err != nil {
		return nil, err
	}
	return &calibratedTx{db: db}, nil
}

func (db *calibratedContentionDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if err := db.acquireConn(ctx); err != nil {
		return pgconn.CommandTag{}, err
	}
	defer db.releaseConn()
	if err := db.ioDelay(ctx); err != nil {
		return pgconn.CommandTag{}, err
	}
	return db.execLocked(sql, args...), nil
}

func (db *calibratedContentionDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if err := db.acquireConn(ctx); err != nil {
		return nil, err
	}
	defer db.releaseConn()
	if err := db.ioDelay(ctx); err != nil {
		return nil, err
	}
	if strings.Contains(sql, "FROM audit_ledger") {
		db.stateMu.Lock()
		rows := make([]store.AuditLedgerEntry, 0, len(db.ledger))
		fromSeq, _ := args[0].(uint64)
		limit, _ := args[1].(int)
		for _, e := range db.ledger {
			if e.SequenceID >= fromSeq {
				rows = append(rows, e)
				if limit > 0 && len(rows) >= limit {
					break
				}
			}
		}
		db.stateMu.Unlock()
		return &auditLedgerRows{entries: rows, idx: -1}, nil
	}
	return newMockRows(nil), nil
}

type auditLedgerRows struct {
	mockRows
	entries []store.AuditLedgerEntry
	idx     int
}

func (r *auditLedgerRows) Next() bool {
	r.idx++
	return r.idx < len(r.entries)
}

func (r *auditLedgerRows) Scan(dest ...any) error {
	if r.idx < 0 || r.idx >= len(r.entries) {
		return pgx.ErrNoRows
	}
	e := r.entries[r.idx]
	*dest[0].(*uint64) = e.SequenceID
	*dest[1].(**string) = e.RunID
	*dest[2].(*string) = e.EventType
	*dest[3].(*string) = e.PrevBlockHash
	*dest[4].(*string) = e.CurrentBlockHash
	*dest[5].(*string) = e.ArtifactSHA
	*dest[6].(**string) = e.PayloadData
	*dest[7].(*string) = e.AttestationPublicKey
	*dest[8].(*string) = e.AttestationSignature
	*dest[9].(*time.Time) = e.BlockTimestamp
	return nil
}

func (db *calibratedContentionDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if err := db.acquireConn(ctx); err != nil {
		return &mockRow{scanFn: func(dest ...any) error { return err }}
	}
	defer db.releaseConn()
	if err := db.ioDelay(ctx); err != nil {
		return &mockRow{scanFn: func(dest ...any) error { return err }}
	}
	return db.queryRowLocked(sql, args...)
}

func (db *calibratedContentionDB) execLocked(sql string, args ...any) pgconn.CommandTag {
	if strings.Contains(sql, "UPDATE validation_runs") && strings.Contains(sql, "SET current_state") && len(args) >= 2 {
		id, _ := args[0].(string)
		next, _ := args[1].(string)
		db.stateMu.Lock()
		db.runStates[id] = next
		db.stateMu.Unlock()
	}
	return pgconn.NewCommandTag("UPDATE 1")
}

func (db *calibratedContentionDB) queryRowLocked(sql string, args ...any) pgx.Row {
	now := time.Now().UTC().Truncate(time.Microsecond)

	if strings.Contains(sql, "INSERT INTO validation_runs") {
		id := fmt.Sprintf("a0eebc99-9c0b-4ef8-bb6d-%012d", db.rowSeq.Add(1))
		db.stateMu.Lock()
		db.runStates[id] = string(statemachine.StatePending)
		db.stateMu.Unlock()
		return &mockRow{scanFn: func(dest ...any) error {
			*dest[0].(*string) = id
			*dest[1].(*string) = args[0].(string)
			*dest[2].(*string) = args[1].(string)
			*dest[3].(*string) = args[2].(string)
			*dest[4].(*string) = args[3].(string)
			*dest[5].(*int) = 0
			*dest[6].(*bool) = false
			*dest[7].(**string) = nil
			*dest[8].(*time.Time) = now
			*dest[9].(**time.Time) = nil
			return nil
		}}
	}

	if strings.Contains(sql, "INSERT INTO evidence_artifacts") {
		id := fmt.Sprintf("b0eebc99-9c0b-4ef8-bb6d-%012d", db.rowSeq.Add(1))
		return &mockRow{scanFn: func(dest ...any) error {
			*dest[0].(*string) = id
			*dest[1].(*string) = args[0].(string)
			*dest[2].(*string) = args[1].(string)
			*dest[3].(*string) = args[2].(string)
			*dest[4].(*string) = args[3].(string)
			*dest[5].(*string) = args[4].(string)
			*dest[6].(*string) = args[5].(string)
			*dest[7].(*int64) = args[6].(int64)
			*dest[8].(*string) = args[7].(string)
			*dest[9].(**string) = nil
			*dest[10].(*time.Time) = args[9].(time.Time)
			*dest[11].(*string) = args[10].(string)
			*dest[12].(*bool) = args[11].(bool)
			*dest[13].(*string) = args[12].(string)
			*dest[14].(*[]byte) = []byte(`{}`)
			*dest[15].(*time.Time) = now
			return nil
		}}
	}

	// pg_advisory_xact_lock simulation on audit_ledger appends
	if strings.Contains(sql, "pg_advisory_xact_lock") {
		db.advisoryLock.Lock()
		defer db.advisoryLock.Unlock()

		var runPtr *string
		if p, ok := args[0].(*string); ok && p != nil {
			cp := *p
			runPtr = &cp
		}
		var payloadPtr *string
		if p, ok := args[5].(*string); ok && p != nil {
			cp := *p
			payloadPtr = &cp
		}
		ts, _ := args[8].(time.Time)
		db.stateMu.Lock()
		db.ledgerSeq++
		seq := db.ledgerSeq
		db.ledger = append(db.ledger, store.AuditLedgerEntry{
			SequenceID:           seq,
			RunID:                runPtr,
			EventType:            args[1].(string),
			PrevBlockHash:        args[2].(string),
			CurrentBlockHash:     args[3].(string),
			ArtifactSHA:          args[4].(string),
			PayloadData:          payloadPtr,
			AttestationPublicKey: args[6].(string),
			AttestationSignature: args[7].(string),
			BlockTimestamp:       ts,
		})
		db.stateMu.Unlock()
		return &mockRow{scanFn: func(dest ...any) error {
			*dest[0].(*uint64) = seq
			*dest[1].(*time.Time) = ts
			return nil
		}}
	}

	if strings.Contains(sql, "SELECT COUNT(*) FROM audit_ledger") {
		db.stateMu.Lock()
		cnt := int64(len(db.ledger))
		db.stateMu.Unlock()
		return &mockRow{scanFn: func(dest ...any) error {
			*dest[0].(*int64) = cnt
			return nil
		}}
	}

	if strings.Contains(sql, "FROM audit_ledger") && strings.Contains(sql, "ORDER BY sequence_id DESC") {
		db.stateMu.Lock()
		if len(db.ledger) == 0 {
			db.stateMu.Unlock()
			return &mockRow{scanFn: func(dest ...any) error { return pgx.ErrNoRows }}
		}
		latest := db.ledger[len(db.ledger)-1]
		db.stateMu.Unlock()
		return &mockRow{scanFn: func(dest ...any) error {
			*dest[0].(*uint64) = latest.SequenceID
			*dest[1].(**string) = latest.RunID
			*dest[2].(*string) = latest.EventType
			*dest[3].(*string) = latest.PrevBlockHash
			*dest[4].(*string) = latest.CurrentBlockHash
			*dest[5].(*string) = latest.ArtifactSHA
			*dest[6].(**string) = latest.PayloadData
			*dest[7].(*string) = latest.AttestationPublicKey
			*dest[8].(*string) = latest.AttestationSignature
			*dest[9].(*time.Time) = latest.BlockTimestamp
			return nil
		}}
	}

	if strings.Contains(sql, "SELECT current_state") && len(args) >= 1 {
		id, _ := args[0].(string)
		db.stateMu.Lock()
		st, ok := db.runStates[id]
		db.stateMu.Unlock()
		if !ok {
			return &mockRow{scanFn: func(dest ...any) error { return pgx.ErrNoRows }}
		}
		return &mockRow{scanFn: func(dest ...any) error {
			*dest[0].(*string) = st
			return nil
		}}
	}

	return &mockRow{}
}

type calibratedTx struct {
	db       *calibratedContentionDB
	rowMu    *sync.Mutex
	finished atomic.Bool
}

func (tx *calibratedTx) Begin(ctx context.Context) (pgx.Tx, error) { return tx, nil }
func (tx *calibratedTx) Commit(ctx context.Context) error {
	if tx.finished.CompareAndSwap(false, true) {
		if tx.rowMu != nil {
			tx.rowMu.Unlock()
		}
		tx.db.releaseConn()
	}
	return nil
}
func (tx *calibratedTx) Rollback(ctx context.Context) error {
	if tx.finished.CompareAndSwap(false, true) {
		if tx.rowMu != nil {
			tx.rowMu.Unlock()
		}
		tx.db.releaseConn()
	}
	return nil
}
func (tx *calibratedTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if err := tx.db.ioDelay(ctx); err != nil {
		return pgconn.CommandTag{}, err
	}
	return tx.db.execLocked(sql, args...), nil
}
func (tx *calibratedTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if err := tx.db.ioDelay(ctx); err != nil {
		return nil, err
	}
	return newMockRows(nil), nil
}
func (tx *calibratedTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if err := tx.db.ioDelay(ctx); err != nil {
		return &mockRow{scanFn: func(dest ...any) error { return err }}
	}
	if strings.Contains(sql, "FOR UPDATE") && len(args) >= 1 {
		if id, ok := args[0].(string); ok && tx.rowMu == nil {
			m := tx.db.rowLock(id)
			m.Lock()
			tx.rowMu = m
		}
	}
	return tx.db.queryRowLocked(sql, args...)
}
func (tx *calibratedTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (tx *calibratedTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults { return nil }
func (tx *calibratedTx) LargeObjects() pgx.LargeObjects                              { return pgx.LargeObjects{} }
func (tx *calibratedTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (tx *calibratedTx) Conn() *pgx.Conn { return nil }

func runCalibratedAgentBurst(t *testing.T, maxConns int32, numAgents int, simRTT time.Duration) (totalElapsed time.Duration, p50, p95, p99 time.Duration, db *calibratedContentionDB) {
	t.Helper()
	db = newCalibratedContentionDB(maxConns, simRTT)
	runRepo := repository.NewValidationRunRepository(db)
	evRepo := repository.NewEvidenceArtifactRepository(db)

	latencies := make([]time.Duration, numAgents)
	var wg sync.WaitGroup
	wg.Add(numAgents)
	gate := make(chan struct{})

	start := time.Now()
	for i := 0; i < numAgents; i++ {
		idx := i
		go func() {
			defer wg.Done()
			<-gate
			opStart := time.Now()
			ctx := context.Background()

			run, err := runRepo.Create(ctx, &store.ValidationRun{
				CampaignID:   "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
				TargetID:     "b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a22",
				PluginID:     "plugin-mitre-t1082",
				CurrentState: statemachine.StatePending,
			})
			if err != nil {
				t.Errorf("worker %d create run: %v", idx, err)
				return
			}
			transitions := [][2]statemachine.State{
				{statemachine.StatePending, statemachine.StateScopeValidating},
				{statemachine.StateScopeValidating, statemachine.StateQueued},
				{statemachine.StateQueued, statemachine.StateDispatched},
				{statemachine.StateDispatched, statemachine.StateRunning},
				{statemachine.StateRunning, statemachine.StateEvidenceCollected},
				{statemachine.StateEvidenceCollected, statemachine.StateCleanupOrdered},
				{statemachine.StateCleanupOrdered, statemachine.StateCompleted},
			}
			for _, tr := range transitions {
				if err := runRepo.UpdateState(ctx, run.ID, tr[0], tr[1]); err != nil {
					t.Errorf("worker %d transition %s->%s: %v", idx, tr[0], tr[1], err)
					return
				}
			}
			if _, err := evRepo.Create(ctx, &store.EvidenceArtifact{
				RunID:        run.ID,
				ArtifactType: "execution_evidence",
				ObjectKey:    fmt.Sprintf("runs/%s/art_%d.bin", run.ID, idx),
				SizeBytes:    4096,
				S3ETag:       fmt.Sprintf("etag-%04d", idx),
				SHA256Digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			}); err != nil {
				t.Errorf("worker %d create artifact: %v", idx, err)
				return
			}
			latencies[idx] = time.Since(opStart)
		}()
	}
	close(gate)
	wg.Wait()
	totalElapsed = time.Since(start)

	if db.activeConns.Load() != 0 {
		t.Fatalf("connection leak in calibrated pool: activeConns=%d", db.activeConns.Load())
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 = latencies[len(latencies)*50/100]
	p95 = latencies[len(latencies)*95/100]
	p99 = latencies[len(latencies)*99/100]
	return totalElapsed, p50, p95, p99, db
}

// TestIOBottleneck_CalibratedPool25Vs64_200ConcurrentAgents quantifies how pgxpool max_conns=25
// creates acquire queueing under 200 concurrent agents vs max_conns=64 (calibrated 250us SQL RTT model).
func TestIOBottleneck_CalibratedPool25Vs64_200ConcurrentAgents(t *testing.T) {
	const numAgents = 200
	const simRTT = 250 * time.Microsecond

	el25, p50_25, p95_25, p99_25, db25 := runCalibratedAgentBurst(t, 25, numAgents, simRTT)
	el64, p50_64, p95_64, p99_64, db64 := runCalibratedAgentBurst(t, 64, numAgents, simRTT)

	t.Logf("=== Calibrated Port 5099 Pool Sizing Bottleneck (N=%d agents, simSQLRTT=%v) ===", numAgents, simRTT)
	t.Logf("  PoolMaxConns=25: total=%v (%.1f runs/s), P50=%v P95=%v P99=%v | EmptyAcquires=%d/%d MaxWait=%v MaxActive=%d",
		el25, float64(numAgents)/el25.Seconds(), p50_25, p95_25, p99_25,
		db25.emptyAcqCnt.Load(), db25.acquireCnt.Load(), time.Duration(db25.waitMaxNs.Load()), db25.maxObserved.Load())
	t.Logf("  PoolMaxConns=64: total=%v (%.1f runs/s), P50=%v P95=%v P99=%v | EmptyAcquires=%d/%d MaxWait=%v MaxActive=%d",
		el64, float64(numAgents)/el64.Seconds(), p50_64, p95_64, p99_64,
		db64.emptyAcqCnt.Load(), db64.acquireCnt.Load(), time.Duration(db64.waitMaxNs.Load()), db64.maxObserved.Load())

	if db25.emptyAcqCnt.Load() == 0 {
		t.Errorf("expected PoolMaxConns=25 under 200 concurrent agents to record pool acquire starvation (EmptyAcquireCount > 0)")
	}
	if db25.maxObserved.Load() > 25 || db64.maxObserved.Load() > 64 {
		t.Fatalf("pool max conns bound violated: p25=%d p64=%d", db25.maxObserved.Load(), db64.maxObserved.Load())
	}
}

// TestIOBottleneck_AuditLedgerAdvisoryLockSerialization isolates the pg_advisory_xact_lock +
// LedgerService.mu 4-roundtrip serialization bottleneck under 200 concurrent writers.
func TestIOBottleneck_AuditLedgerAdvisoryLockSerialization(t *testing.T) {
	const numWriters = 200
	const simRTT = 200 * time.Microsecond

	for _, poolMax := range []int32{25, 64} {
		db := newCalibratedContentionDB(poolMax, simRTT)
		ledgerRepo := repository.NewAuditLedgerRepository(db)
		ledgerSvc := evidence.NewLedgerService(ledgerRepo)

		latencies := make([]time.Duration, numWriters)
		var wg sync.WaitGroup
		wg.Add(numWriters)
		gate := make(chan struct{})

		start := time.Now()
		for i := 0; i < numWriters; i++ {
			idx := i
			go func() {
				defer wg.Done()
				<-gate
				t0 := time.Now()
				runID := fmt.Sprintf("c0eebc99-9c0b-4ef8-bb6d-%012d", idx)
				payload := fmt.Sprintf("s3://rric00-evidence-vault/runs/%s/art.bin", runID)
				if _, err := ledgerSvc.RecordAttestedEvent(
					context.Background(),
					runID,
					"EVIDENCE_CAPTURED",
					"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
					&payload,
					"aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
					"11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
				); err != nil {
					t.Errorf("writer %d RecordAttestedEvent failed: %v", idx, err)
					return
				}
				latencies[idx] = time.Since(t0)
			}()
		}
		close(gate)
		wg.Wait()
		elapsed := time.Since(start)

		if err := ledgerSvc.VerifyFullChain(context.Background(), 50); err != nil {
			t.Fatalf("VerifyFullChain failed (pool=%d): %v", poolMax, err)
		}
		totalBlocks, _ := ledgerRepo.CountBlocks(context.Background())
		if totalBlocks != numWriters+1 {
			t.Fatalf("expected %d ledger blocks, got %d", numWriters+1, totalBlocks)
		}

		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		t.Logf("Calibrated AuditLedger Serialization (pool_max=%d, N=%d, simRTT=%v): total=%v (%.1f blocks/s), P50=%v P95=%v P99=%v | DBQueries=%d EmptyAcq=%d",
			poolMax, numWriters, simRTT, elapsed, float64(numWriters)/elapsed.Seconds(),
			latencies[len(latencies)*50/100], latencies[len(latencies)*95/100], latencies[len(latencies)*99/100],
			db.acquireCnt.Load(), db.emptyAcqCnt.Load())
	}
}

func BenchmarkCalibratedStore_RowOps(b *testing.B) {
	for _, maxConns := range []int32{25, 64} {
		b.Run(fmt.Sprintf("PoolMax_%d", maxConns), func(b *testing.B) {
			db := newCalibratedContentionDB(maxConns, 100*time.Microsecond)
			runRepo := repository.NewValidationRunRepository(db)
			ctx := context.Background()
			b.SetParallelism(16)
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					run, err := runRepo.Create(ctx, &store.ValidationRun{
						CampaignID:   "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
						TargetID:     "b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a22",
						PluginID:     "plugin-mitre-t1082",
						CurrentState: statemachine.StatePending,
					})
					if err == nil {
						_ = runRepo.UpdateState(ctx, run.ID, statemachine.StatePending, statemachine.StateScopeValidating)
					}
				}
			})
			b.StopTimer()
			b.ReportMetric(float64(db.emptyAcqCnt.Load()), "empty_acquires")
		})
	}
}
