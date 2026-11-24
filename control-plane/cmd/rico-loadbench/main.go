package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/pkg/protocol"
)

type BenchConfig struct {
	Mode         string
	Agents       int
	Workers      int
	QueueCap     int
	Chunks       int
	ChunkBytes   int
	Telemetry    int
	PoolMaxConns int
	SimDBRTT     time.Duration
	DBHost       string
	DBPort       int
	DBName       string
	DBUser       string
	DBPass       string
	DBSSLMode    string
	Migrations   string
	JSONOutput   bool
}

type LatencySummary struct {
	Samples int     `json:"samples"`
	MinMs   float64 `json:"min_ms"`
	MeanMs  float64 `json:"mean_ms"`
	P50Ms   float64 `json:"p50_ms"`
	P95Ms   float64 `json:"p95_ms"`
	P99Ms   float64 `json:"p99_ms"`
	MaxMs   float64 `json:"max_ms"`
}

type BenchmarkReport struct {
	Mode                 string         `json:"mode"`
	Agents               int            `json:"agents"`
	Workers              int            `json:"workers"`
	QueueCapacity        int            `json:"queue_capacity"`
	PoolMaxConns         int            `json:"pool_max_conns"`
	SimDBRTTUs           int64          `json:"sim_db_rtt_us"`
	DBPort               int            `json:"db_port"`
	TotalDurationMs      float64        `json:"total_duration_ms"`
	ThroughputOpsSec     float64        `json:"throughput_ops_sec"`
	HandshakeThroughput  float64        `json:"handshake_ops_sec,omitempty"`
	TelemetryThroughput  float64        `json:"telemetry_probes_sec,omitempty"`
	ErrorCount           int64          `json:"error_count"`
	ErrorRatePct         float64        `json:"error_rate_pct"`
	QueueAvgWaitMs       float64        `json:"queue_avg_wait_ms"`
	QueueMaxWaitMs       float64        `json:"queue_max_wait_ms"`
	QueueRejectedFull    int64          `json:"queue_rejected_full"`
	PoolEmptyAcquireCnt  int64          `json:"pool_empty_acquire_count"`
	PoolAcquireWaitMs    float64        `json:"pool_acquire_wait_ms"`
	PoolLeakedConns      int32          `json:"pool_leaked_conns"`
	LedgerBlocksVerified bool           `json:"ledger_blocks_verified"`
	LedgerTotalBlocks    int64          `json:"ledger_total_blocks"`
	GoroutineDelta       int            `json:"goroutine_delta"`
	HeapAllocDeltaMB     float64        `json:"heap_alloc_delta_mb"`
	HandshakeLatency     LatencySummary `json:"handshake_latency"`
	TelemetryRTT         LatencySummary `json:"telemetry_rtt"`
	PipelineLatency      LatencySummary `json:"pipeline_latency"`
}

func summarizeDurations(samples []time.Duration) LatencySummary {
	if len(samples) == 0 {
		return LatencySummary{}
	}
	cp := make([]time.Duration, len(samples))
	copy(cp, samples)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })

	var sum time.Duration
	for _, d := range cp {
		sum += d
	}
	toMs := func(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }
	n := len(cp)
	return LatencySummary{
		Samples: n,
		MinMs:   toMs(cp[0]),
		MeanMs:  toMs(sum) / float64(n),
		P50Ms:   toMs(cp[n*50/100]),
		P95Ms:   toMs(cp[n*95/100]),
		P99Ms:   toMs(cp[n*99/100]),
		MaxMs:   toMs(cp[n-1]),
	}
}

func validateBenchConfig(cfg BenchConfig) error {
	if cfg.DBPort != store.MandatoryDatabasePort {
		return fmt.Errorf("%w: got %d", store.ErrInvalidDatabasePort, cfg.DBPort)
	}
	if cfg.Agents <= 0 {
		return errors.New("agents must be > 0")
	}
	if cfg.Workers <= 0 {
		return errors.New("workers must be > 0")
	}
	if cfg.QueueCap <= 0 {
		return errors.New("queue-cap must be > 0")
	}
	if cfg.Chunks <= 0 || cfg.Chunks > math.MaxUint32 {
		return errors.New("chunks must be between 1 and MaxUint32")
	}
	if cfg.ChunkBytes <= 0 {
		return errors.New("chunk-bytes must be > 0")
	}
	if cfg.PoolMaxConns <= 0 || cfg.PoolMaxConns > math.MaxInt32 {
		return errors.New("pool-max-conns must be between 1 and MaxInt32")
	}
	if cfg.Mode != "wire-memory" && cfg.Mode != "postgres-5099" {
		return fmt.Errorf("unsupported --mode %q (want wire-memory or postgres-5099)", cfg.Mode)
	}
	return nil
}

// poolContentionGate models a bounded connection pool semaphore + calibrated SQL RTT
// when running in wire-memory mode with --sim-db-rtt > 0.
type poolContentionGate struct {
	sem           chan struct{}
	rtt           time.Duration
	emptyAcquires atomic.Int64
	acquireWaitNs atomic.Int64
}

func newPoolContentionGate(maxConns int, rtt time.Duration) *poolContentionGate {
	return &poolContentionGate{
		sem: make(chan struct{}, maxConns),
		rtt: rtt,
	}
}

func (g *poolContentionGate) simulateOp(ctx context.Context, queries int) {
	if g == nil || g.rtt <= 0 {
		return
	}
	select {
	case g.sem <- struct{}{}:
	default:
		g.emptyAcquires.Add(1)
		ws := time.Now()
		select {
		case g.sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		g.acquireWaitNs.Add(time.Since(ws).Nanoseconds())
	}
	defer func() { <-g.sem }()

	t := time.NewTimer(time.Duration(queries) * g.rtt)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

type throttledRunRepo struct {
	inner store.ValidationRunRepository
	gate  *poolContentionGate
}

func (r *throttledRunRepo) Create(ctx context.Context, run *store.ValidationRun) (*store.ValidationRun, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.Create(ctx, run)
}
func (r *throttledRunRepo) GetByID(ctx context.Context, id string) (*store.ValidationRun, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.GetByID(ctx, id)
}
func (r *throttledRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.GetState(ctx, id)
}
func (r *throttledRunRepo) GetByCampaignID(ctx context.Context, cid string) ([]store.ValidationRun, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.GetByCampaignID(ctx, cid)
}
func (r *throttledRunRepo) UpdateState(ctx context.Context, id string, exp, next statemachine.State) error {
	r.gate.simulateOp(ctx, 2)
	return r.inner.UpdateState(ctx, id, exp, next)
}
func (r *throttledRunRepo) SetCleanupVerified(ctx context.Context, id string, v bool) error {
	r.gate.simulateOp(ctx, 1)
	return r.inner.SetCleanupVerified(ctx, id, v)
}
func (r *throttledRunRepo) SetError(ctx context.Context, id string, e string) error {
	r.gate.simulateOp(ctx, 1)
	return r.inner.SetError(ctx, id, e)
}
func (r *throttledRunRepo) SetFinished(ctx context.Context, id string, t time.Time, d int) error {
	r.gate.simulateOp(ctx, 1)
	return r.inner.SetFinished(ctx, id, t, d)
}
func (r *throttledRunRepo) Delete(ctx context.Context, id string) error {
	r.gate.simulateOp(ctx, 1)
	return r.inner.Delete(ctx, id)
}

type throttledEvidenceRepo struct {
	inner store.EvidenceArtifactRepository
	gate  *poolContentionGate
}

func (r *throttledEvidenceRepo) Create(ctx context.Context, a *store.EvidenceArtifact) (*store.EvidenceArtifact, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.Create(ctx, a)
}
func (r *throttledEvidenceRepo) GetByID(ctx context.Context, id string) (*store.EvidenceArtifact, error) {
	return r.inner.GetByID(ctx, id)
}
func (r *throttledEvidenceRepo) GetByRunID(ctx context.Context, runID string) ([]store.EvidenceArtifact, error) {
	return r.inner.GetByRunID(ctx, runID)
}
func (r *throttledEvidenceRepo) GetBySHA256(ctx context.Context, d string) ([]store.EvidenceArtifact, error) {
	return r.inner.GetBySHA256(ctx, d)
}
func (r *throttledEvidenceRepo) ListRecent(ctx context.Context, l int) ([]store.EvidenceArtifact, error) {
	return r.inner.ListRecent(ctx, l)
}
func (r *throttledEvidenceRepo) CountByRunID(ctx context.Context, runID string) (int64, error) {
	return r.inner.CountByRunID(ctx, runID)
}
func (r *throttledEvidenceRepo) Delete(ctx context.Context, id string) error {
	return r.inner.Delete(ctx, id)
}

type throttledLedgerRepo struct {
	inner store.AuditLedgerRepository
	gate  *poolContentionGate
}

func (r *throttledLedgerRepo) AppendBlock(ctx context.Context, e *store.AuditLedgerEntry) (uint64, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.AppendBlock(ctx, e)
}
func (r *throttledLedgerRepo) ReadChain(ctx context.Context, fromSeq uint64, limit int) ([]store.AuditLedgerEntry, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.ReadChain(ctx, fromSeq, limit)
}
func (r *throttledLedgerRepo) GetLatestBlock(ctx context.Context) (*store.AuditLedgerEntry, error) {
	r.gate.simulateOp(ctx, 1)
	return r.inner.GetLatestBlock(ctx)
}
func (r *throttledLedgerRepo) CountBlocks(ctx context.Context) (int64, error) {
	return r.inner.CountBlocks(ctx)
}

func dialWireBenchAgent(
	wireAddr string,
	wirePubKey ed25519.PublicKey,
	masterScopePub ed25519.PublicKey,
	agentIP string,
	chunks int,
	chunkBytes int,
) (time.Duration, func(), error) {
	hsStart := time.Now()
	conn, err := net.DialTimeout("tcp", wireAddr, 5*time.Second)
	if err != nil {
		return 0, nil, err
	}
	codec := protocol.NewStreamCodec(conn)
	hs, err := protocol.NewClientHandshakeSession(wirePubKey)
	if err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	const streamID uint16 = 1
	initFr, err := hs.BuildInitFrame(streamID)
	if err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	if err := codec.WriteFrame(initFr); err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	respFr, err := codec.ReadFrame()
	if err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	if err := hs.HandleResp(respFr); err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	estFr, err := hs.BuildEstablishedFrameWithLocalIPs(streamID, []string{agentIP})
	if err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	if err := codec.WriteFrame(estFr); err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	hsLat := time.Since(hsStart)

	attPub, attPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = conn.Close()
		return 0, nil, err
	}
	verifier, err := scope.NewTokenVerifier(masterScopePub)
	if err != nil {
		_ = conn.Close()
		return 0, nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)

	var seq uint32
	sendEncrypted := func(fType protocol.FrameType, flags uint8, payload any) error {
		data, encErr := protocol.EncodeJSON(payload)
		if encErr != nil {
			return encErr
		}
		seq++
		nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
		fr := protocol.NewEncryptedFrame(fType, streamID, seq, nonce, nil, nil, flags|protocol.FlagEncrypted)
		if err := protocol.EncryptFrame(fr, data, hs.SessionKey()); err != nil {
			return err
		}
		return codec.WriteFrame(fr)
	}

	go func() {
		defer wg.Done()
		defer func() { _ = conn.Close() }()
		for {
			if ctx.Err() != nil {
				return
			}
			fr, err := codec.ReadFrame()
			if err != nil {
				return
			}
			pt, err := protocol.DecryptFrame(fr, hs.SessionKey())
			if err != nil {
				return
			}
			switch fr.Header.FrameType {
			case protocol.FrameHeartbeat:
				seq++
				nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
				ack := protocol.NewEncryptedFrame(protocol.FrameHeartbeatAck, streamID, seq, nonce, nil, nil, protocol.FlagEncrypted)
				if protocol.EncryptFrame(ack, pt, hs.SessionKey()) != nil || codec.WriteFrame(ack) != nil {
					return
				}
			case protocol.FrameTaskAssign:
				assign, decErr := protocol.DecodeJSON[protocol.TaskAssignPayload](pt)
				if decErr != nil {
					return
				}
				var signedTok scope.SignedScopeToken
				if err := json.Unmarshal(assign.SignedScopeToken, &signedTok); err != nil {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{TaskID: assign.TaskID, Status: "REJECTED", ErrorMessage: "bad token"})
					continue
				}
				if tp, err := verifier.VerifyToken(signedTok.RawJSON, signedTok.Signature); err != nil || tp.TargetIP != agentIP {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{TaskID: assign.TaskID, Status: "REJECTED", ErrorMessage: "SCOPE_VIOLATION"})
					continue
				}
				if err := sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{TaskID: assign.TaskID, Status: "ACCEPTED", Timestamp: time.Now().Unix()}); err != nil {
					return
				}
				for c := 0; c < chunks; c++ {
					buf := make([]byte, chunkBytes)
					copy(buf, []byte(fmt.Sprintf(`{"task":"%s","chunk":%d}`, assign.TaskID, c)))
					sum := sha256.Sum256(buf)
					shaHex := hex.EncodeToString(sum[:])
					chunkIdx := uint32(c)         // #nosec G115 - loop index bounded by validated chunks
					totalChunks := uint32(chunks) // #nosec G115 - validated positive chunks <= MaxUint32
					sig, signErr := protocol.SignEvidenceAttestation(attPriv, assign.TaskID, chunkIdx, shaHex)
					if signErr != nil {
						return
					}
					var flags uint8
					isLast := c == chunks-1
					if isLast {
						flags = protocol.FlagLastChunk
					}
					if err := sendEncrypted(protocol.FrameEvidenceStream, flags, protocol.EvidenceChunkPayload{
						TaskID: assign.TaskID, ChunkIndex: chunkIdx, TotalChunks: totalChunks,
						IsLastChunk: isLast, SHA256Checksum: shaHex, Data: buf,
						AttestationPublicKey: attPub, AttestationSignature: sig,
					}); err != nil {
						return
					}
				}
			case protocol.FrameCleanupOrder:
				cleanOrd, _ := protocol.DecodeJSON[protocol.CleanupOrderPayload](pt)
				tid := ""
				if cleanOrd != nil {
					tid = cleanOrd.TaskID
				}
				_ = sendEncrypted(protocol.FrameCleanupAck, 0, protocol.CleanupAckPayload{TaskID: tid, Success: true, ResidualZero: true})
			case protocol.FrameTerminate:
				return
			}
		}
	}()

	return hsLat, func() {
		cancel()
		_ = conn.Close()
		wg.Wait()
	}, nil
}

func runWireLoadBench(cfg BenchConfig) (*BenchmarkReport, error) {
	if err := validateBenchConfig(cfg); err != nil {
		return nil, err
	}

	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	initialGoroutines := runtime.NumGoroutine()

	ctx := context.Background()
	repos := store.NewMemoryRepositories()
	var gate *poolContentionGate
	runRepo := repos.ValidationRuns
	evRepo := repos.Evidence
	ledgerRepo := repos.AuditLedger
	if cfg.SimDBRTT > 0 {
		gate = newPoolContentionGate(cfg.PoolMaxConns, cfg.SimDBRTT)
		runRepo = &throttledRunRepo{inner: repos.ValidationRuns, gate: gate}
		evRepo = &throttledEvidenceRepo{inner: repos.Evidence, gate: gate}
		ledgerRepo = &throttledLedgerRepo{inner: repos.AuditLedger, gate: gate}
	}

	ws, err := repos.Workspaces.Create(ctx, "ws-loadbench", "Rric00 Bench")
	if err != nil {
		return nil, err
	}
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID: ws.ID, Name: "bench-scope",
		AllowedCIDRs: []string{"10.0.0.0/8"}, BlacklistedIPs: []string{},
		WindowStart: time.Now().Add(-1 * time.Hour), WindowEnd: time.Now().Add(2 * time.Hour),
		SigningPubkey: "bench-key",
	})
	if err != nil {
		return nil, err
	}
	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID: ws.ID, Name: "bench-camp", MitreProfile: "T1082", Status: store.CampaignStatusActive,
	})
	if err != nil {
		return nil, err
	}

	tokenSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		return nil, err
	}
	scopeSvc := scope.NewScopeService(repos.Scopes, scope.NewGatekeeper())
	ledgerSvc := evidence.NewLedgerService(ledgerRepo)
	ingester := evidence.NewEvidenceIngester(evRepo, ledgerSvc)
	lifecycleMgr := orchestrator.NewSessionLifecycleManager(runRepo, ingester)

	_, wirePriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		return nil, err
	}
	dispatcher, err := orchestrator.NewWireDispatcher(orchestrator.DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    wirePriv,
		HandshakeTimeout: 15 * time.Second,
		WriteTimeout:     15 * time.Second,
		ReadTimeout:      30 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	if err := dispatcher.Start(); err != nil {
		return nil, err
	}
	defer func() { _ = dispatcher.Stop() }()

	wireAddr := dispatcher.ListenAddr()
	wirePub := ed25519.PublicKey(dispatcher.MasterPubKey())

	agentIPs := make([]string, cfg.Agents)
	stops := make([]func(), cfg.Agents)
	hsLats := make([]time.Duration, cfg.Agents)
	var errCount atomic.Int64

	var hsWg sync.WaitGroup
	hsGate := make(chan struct{})
	hsStart := time.Now()
	for i := 0; i < cfg.Agents; i++ {
		idx := i
		octet2 := (idx / 200) + 1
		octet3 := (idx % 200) + 10
		agentIP := fmt.Sprintf("10.220.%d.%d", octet2, octet3)
		agentIPs[idx] = agentIP
		hsWg.Add(1)
		go func() {
			defer hsWg.Done()
			<-hsGate
			lat, stopFn, dialErr := dialWireBenchAgent(wireAddr, wirePub, tokenSigner.PublicKey(), agentIP, cfg.Chunks, cfg.ChunkBytes)
			if dialErr != nil {
				errCount.Add(1)
				return
			}
			hsLats[idx] = lat
			stops[idx] = stopFn
		}()
	}
	close(hsGate)
	hsWg.Wait()
	hsElapsed := time.Since(hsStart)

	defer func() {
		for _, fn := range stops {
			if fn != nil {
				fn()
			}
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for dispatcher.ActiveSessionCount() < cfg.Agents && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Telemetry burst
	sessions := dispatcher.ListSessions()
	hbLats := make([]time.Duration, 0, len(sessions)*cfg.Telemetry)
	var hbMu sync.Mutex
	var hbWg sync.WaitGroup
	hbStart := time.Now()
	for _, sess := range sessions {
		s := sess
		hbWg.Add(1)
		go func() {
			defer hbWg.Done()
			for r := 0; r < cfg.Telemetry; r++ {
				if s.SendHeartbeat() != nil {
					errCount.Add(1)
					return
				}
				rtt, err := s.ReceiveHeartbeatAck()
				if err != nil {
					errCount.Add(1)
					return
				}
				hbMu.Lock()
				hbLats = append(hbLats, rtt)
				hbMu.Unlock()
			}
		}()
	}
	hbWg.Wait()
	hbElapsed := time.Since(hbStart)

	// Orchestration + Queue + Ingestion Pipeline
	qCap := cfg.QueueCap
	if qCap < cfg.Agents+16 {
		qCap = cfg.Agents + 16
	}
	q := jobqueue.NewPriorityJobQueue(qCap)
	limiter := jobqueue.NewTargetLimiter(100.0, 1000.0)
	orch, err := orchestrator.NewOrchestrator(orchestrator.OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  tokenSigner,
		JobQueue:     q,
		RunRepo:      runRepo,
		Dispatcher:   dispatcher,
		LifecycleMgr: lifecycleMgr,
	})
	if err != nil {
		return nil, err
	}

	var execMu sync.Mutex
	execLats := make([]time.Duration, 0, cfg.Agents)
	var doneCount atomic.Int64
	pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: cfg.Workers,
		Queue:      q,
		Limiter:    limiter,
		Handler: jobqueue.JobHandlerFunc(func(c context.Context, job *jobqueue.ValidationJob) error {
			t0 := time.Now()
			e := orch.ExecuteJob(c, job)
			d := time.Since(t0)
			execMu.Lock()
			execLats = append(execLats, d)
			execMu.Unlock()
			if e != nil {
				errCount.Add(1)
			}
			doneCount.Add(1)
			return e
		}),
		MaxBackoff: 50 * time.Millisecond,
	})
	if err != nil {
		return nil, err
	}
	pool.Start()

	targetIDs := make([]string, cfg.Agents)
	for i := 0; i < cfg.Agents; i++ {
		tgt, err := repos.Targets.Create(ctx, &store.Target{
			ScopeID: sc.ID, IPAddress: net.ParseIP(agentIPs[i]),
			Hostname: fmt.Sprintf("bench-agent-%03d", i), OSType: "linux", Arch: "x86_64",
		})
		if err != nil {
			return nil, err
		}
		targetIDs[i] = tgt.ID
	}

	pipeStart := time.Now()
	var admitWg sync.WaitGroup
	for i := 0; i < cfg.Agents; i++ {
		idx := i
		admitWg.Add(1)
		go func() {
			defer admitWg.Done()
			if _, err := orch.StartValidation(ctx, orchestrator.StartValidationRequest{
				CampaignID: camp.ID, TargetID: targetIDs[idx], ScopeID: sc.ID,
				TargetIP: agentIPs[idx], PluginID: "plugin-mitre-t1082",
				Priority: jobqueue.Priority(idx % 4), Payload: []byte(`{"bench":true}`),
				Timeout: 30 * time.Second,
			}); err != nil {
				errCount.Add(1)
				doneCount.Add(1)
			}
		}()
	}
	admitWg.Wait()

	waitDeadline := time.Now().Add(60 * time.Second)
	for doneCount.Load() < int64(cfg.Agents) && time.Now().Before(waitDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	pipeElapsed := time.Since(pipeStart)
	pool.Stop()

	ledgerOK := ledgerSvc.VerifyFullChain(ctx, 100) == nil
	totalBlocks, _ := repos.AuditLedger.CountBlocks(ctx)
	qMetrics := q.Metrics()

	for i, fn := range stops {
		if fn != nil {
			fn()
			stops[i] = nil
		}
	}
	_ = dispatcher.Stop()

	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	goroutineDelta := runtime.NumGoroutine() - initialGoroutines

	var emptyAcq int64
	var acqWaitMs float64
	if gate != nil {
		emptyAcq = gate.emptyAcquires.Load()
		acqWaitMs = float64(gate.acquireWaitNs.Load()) / 1e6
	}

	var heapDeltaMB float64
	if mAfter.HeapAlloc > mBefore.HeapAlloc {
		heapDeltaMB = float64(mAfter.HeapAlloc-mBefore.HeapAlloc) / (1024 * 1024)
	}

	errs := errCount.Load()
	return &BenchmarkReport{
		Mode:                 cfg.Mode,
		Agents:               cfg.Agents,
		Workers:              cfg.Workers,
		QueueCapacity:        qCap,
		PoolMaxConns:         cfg.PoolMaxConns,
		SimDBRTTUs:           cfg.SimDBRTT.Microseconds(),
		DBPort:               cfg.DBPort,
		TotalDurationMs:      float64(pipeElapsed.Nanoseconds()) / 1e6,
		ThroughputOpsSec:     float64(cfg.Agents) / pipeElapsed.Seconds(),
		HandshakeThroughput:  float64(cfg.Agents) / hsElapsed.Seconds(),
		TelemetryThroughput:  float64(len(hbLats)) / hbElapsed.Seconds(),
		ErrorCount:           errs,
		ErrorRatePct:         (float64(errs) / float64(cfg.Agents)) * 100.0,
		QueueAvgWaitMs:       float64(qMetrics.AvgQueueWait.Nanoseconds()) / 1e6,
		QueueMaxWaitMs:       float64(qMetrics.MaxQueueWait.Nanoseconds()) / 1e6,
		QueueRejectedFull:    qMetrics.RejectedFull,
		PoolEmptyAcquireCnt:  emptyAcq,
		PoolAcquireWaitMs:    acqWaitMs,
		LedgerBlocksVerified: ledgerOK,
		LedgerTotalBlocks:    totalBlocks,
		GoroutineDelta:       goroutineDelta,
		HeapAllocDeltaMB:     heapDeltaMB,
		HandshakeLatency:     summarizeDurations(hsLats),
		TelemetryRTT:         summarizeDurations(hbLats),
		PipelineLatency:      summarizeDurations(execLats),
	}, nil
}

func runPostgresLoadBench(cfg BenchConfig) (*BenchmarkReport, error) {
	if err := validateBenchConfig(cfg); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	poolMaxConns := int32(cfg.PoolMaxConns) // #nosec G115 - validated <= MaxInt32 in validateBenchConfig
	dbCfg := store.Config{
		Host:         cfg.DBHost,
		Port:         cfg.DBPort,
		Database:     cfg.DBName,
		User:         cfg.DBUser,
		Password:     cfg.DBPass,
		SSLMode:      cfg.DBSSLMode,
		PoolMaxConns: poolMaxConns,
	}
	pool, err := store.NewPostgresPool(ctx, dbCfg)
	if err != nil {
		return nil, fmt.Errorf("connect Port 5099 PostgreSQL: %w", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping Port 5099 PostgreSQL: %w", err)
	}
	migrationsDir := cfg.Migrations
	if _, statErr := os.Stat(migrationsDir); statErr != nil && migrationsDir == "deployments/migrations" {
		if _, parentErr := os.Stat("../deployments/migrations"); parentErr == nil {
			migrationsDir = "../deployments/migrations"
		}
	}
	migrator := store.NewMigrator(pool, migrationsDir)
	if _, err := migrator.Up(); err != nil {
		return nil, fmt.Errorf("migrate up: %w", err)
	}

	repos := repository.NewRepositories(pool)
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
	ws, err := repos.Workspaces.Create(ctx, fmt.Sprintf("rico-bench-%d", time.Now().UnixNano()), "Load Bench")
	if err != nil {
		return nil, err
	}
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID: ws.ID, Name: "pg-bench-scope", AllowedCIDRs: []string{"10.0.0.0/8"}, BlacklistedIPs: []string{},
		WindowStart: time.Now().Add(-1 * time.Hour), WindowEnd: time.Now().Add(24 * time.Hour), SigningPubkey: "bench",
	})
	if err != nil {
		return nil, err
	}
	tgt, err := repos.Targets.Create(ctx, &store.Target{
		ScopeID: sc.ID, IPAddress: net.ParseIP("10.10.0.10"), Hostname: "pg-bench", OSType: "linux", Arch: "x86_64",
	})
	if err != nil {
		return nil, err
	}
	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID: ws.ID, Name: "pg-bench-camp", MitreProfile: "T1082", Status: store.CampaignStatusActive,
	})
	if err != nil {
		return nil, err
	}

	initialGoroutines := runtime.NumGoroutine()
	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)

	lats := make([]time.Duration, cfg.Agents)
	var errCnt atomic.Int64
	var wg sync.WaitGroup
	wg.Add(cfg.Agents)
	gate := make(chan struct{})
	start := time.Now()

	for i := 0; i < cfg.Agents; i++ {
		idx := i
		go func() {
			defer wg.Done()
			<-gate
			t0 := time.Now()
			run, err := repos.ValidationRuns.Create(ctx, &store.ValidationRun{
				CampaignID: camp.ID, TargetID: tgt.ID, PluginID: "plugin-mitre-t1082", CurrentState: statemachine.StatePending,
			})
			if err != nil {
				errCnt.Add(1)
				return
			}
			for _, tr := range [][2]statemachine.State{
				{statemachine.StatePending, statemachine.StateScopeValidating},
				{statemachine.StateScopeValidating, statemachine.StateQueued},
				{statemachine.StateQueued, statemachine.StateDispatched},
				{statemachine.StateDispatched, statemachine.StateRunning},
				{statemachine.StateRunning, statemachine.StateEvidenceCollected},
				{statemachine.StateEvidenceCollected, statemachine.StateCleanupOrdered},
				{statemachine.StateCleanupOrdered, statemachine.StateCompleted},
			} {
				if err := repos.ValidationRuns.UpdateState(ctx, run.ID, tr[0], tr[1]); err != nil {
					errCnt.Add(1)
					return
				}
			}
			if _, err := repos.Evidence.Create(ctx, &store.EvidenceArtifact{
				RunID: run.ID, ArtifactType: "execution_evidence",
				ObjectKey: fmt.Sprintf("runs/%s/art_%d.bin", run.ID, idx), SizeBytes: int64(cfg.Chunks * cfg.ChunkBytes),
				S3ETag: fmt.Sprintf("etag-%d", idx), SHA256Digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			}); err != nil {
				errCnt.Add(1)
				return
			}
			payload := fmt.Sprintf("s3://rric00-evidence-vault/runs/%s/art_%d.bin", run.ID, idx)
			if _, err := ledgerSvc.RecordAttestedEvent(ctx, run.ID, "EVIDENCE_CAPTURED",
				"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", &payload, "", ""); err != nil {
				errCnt.Add(1)
				return
			}
			lats[idx] = time.Since(t0)
		}()
	}
	close(gate)
	wg.Wait()
	elapsed := time.Since(start)

	ledgerOK := ledgerSvc.VerifyFullChain(ctx, 100) == nil
	totalBlocks, _ := repos.AuditLedger.CountBlocks(ctx)
	poolStats := store.SnapshotPoolStats(pool)

	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	var heapDeltaMB float64
	if mAfter.HeapAlloc > mBefore.HeapAlloc {
		heapDeltaMB = float64(mAfter.HeapAlloc-mBefore.HeapAlloc) / (1024 * 1024)
	}

	errs := errCnt.Load()
	return &BenchmarkReport{
		Mode:                 cfg.Mode,
		Agents:               cfg.Agents,
		Workers:              cfg.Agents,
		PoolMaxConns:         cfg.PoolMaxConns,
		DBPort:               cfg.DBPort,
		TotalDurationMs:      float64(elapsed.Nanoseconds()) / 1e6,
		ThroughputOpsSec:     float64(cfg.Agents) / elapsed.Seconds(),
		ErrorCount:           errs,
		ErrorRatePct:         (float64(errs) / float64(cfg.Agents)) * 100.0,
		PoolEmptyAcquireCnt:  poolStats.EmptyAcquireCount,
		PoolAcquireWaitMs:    float64(poolStats.AcquireDuration.Nanoseconds()) / 1e6,
		PoolLeakedConns:      poolStats.AcquiredConns,
		LedgerBlocksVerified: ledgerOK,
		LedgerTotalBlocks:    totalBlocks,
		GoroutineDelta:       runtime.NumGoroutine() - initialGoroutines,
		HeapAllocDeltaMB:     heapDeltaMB,
		PipelineLatency:      summarizeDurations(lats),
	}, nil
}

func printReport(rep *BenchmarkReport, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Printf("=== Rric00 Empirical Load & Concurrency Benchmark (%s) ===\n", rep.Mode)
	fmt.Printf("  Agents / Workers / Queue : %d / %d / %d\n", rep.Agents, rep.Workers, rep.QueueCapacity)
	fmt.Printf("  DB Port / PoolMaxConns   : %d / %d (SimRTT=%dµs)\n", rep.DBPort, rep.PoolMaxConns, rep.SimDBRTTUs)
	fmt.Printf("  Total Duration / Rate    : %.2f ms  (%.2f runs/sec, T=N/Rate consistent)\n", rep.TotalDurationMs, rep.ThroughputOpsSec)
	if rep.HandshakeThroughput > 0 {
		fmt.Printf("  Wire v3 Handshake Storm  : %.2f hs/sec  (P50=%.2fms P95=%.2fms P99=%.2fms)\n",
			rep.HandshakeThroughput, rep.HandshakeLatency.P50Ms, rep.HandshakeLatency.P95Ms, rep.HandshakeLatency.P99Ms)
	}
	if rep.TelemetryThroughput > 0 {
		fmt.Printf("  AEAD Telemetry Burst     : %.2f probes/sec (P50=%.2fms P95=%.2fms P99=%.2fms)\n",
			rep.TelemetryThroughput, rep.TelemetryRTT.P50Ms, rep.TelemetryRTT.P95Ms, rep.TelemetryRTT.P99Ms)
	}
	fmt.Printf("  Internal Queue Wait      : Avg=%.3fms Max=%.3fms RejectedFull=%d\n",
		rep.QueueAvgWaitMs, rep.QueueMaxWaitMs, rep.QueueRejectedFull)
	fmt.Printf("  Pipeline E2E Latency     : P50=%.2fms P95=%.2fms P99=%.2fms Max=%.2fms\n",
		rep.PipelineLatency.P50Ms, rep.PipelineLatency.P95Ms, rep.PipelineLatency.P99Ms, rep.PipelineLatency.MaxMs)
	fmt.Printf("  Store Pool Contention    : EmptyAcquires=%d AcquireWait=%.2fms LeakedConns=%d\n",
		rep.PoolEmptyAcquireCnt, rep.PoolAcquireWaitMs, rep.PoolLeakedConns)
	fmt.Printf("  WORM Audit Ledger        : Blocks=%d Verified=%v\n", rep.LedgerTotalBlocks, rep.LedgerBlocksVerified)
	fmt.Printf("  Errors / Leaks / Heap    : Errors=%d (%.2f%%) GoroutineDelta=%d HeapDelta=%.2f MB\n",
		rep.ErrorCount, rep.ErrorRatePct, rep.GoroutineDelta, rep.HeapAllocDeltaMB)
}

func main() {
	var cfg BenchConfig
	flag.StringVar(&cfg.Mode, "mode", "wire-memory", "Benchmark mode: wire-memory or postgres-5099")
	flag.IntVar(&cfg.Agents, "agents", 250, "Number of concurrent simulated agents")
	flag.IntVar(&cfg.Workers, "workers", 64, "Number of WorkerPool concurrency workers")
	flag.IntVar(&cfg.QueueCap, "queue-cap", 2000, "PriorityJobQueue bounded capacity")
	flag.IntVar(&cfg.Chunks, "chunks", 2, "Evidence stream chunks per validation run")
	flag.IntVar(&cfg.ChunkBytes, "chunk-bytes", 4096, "Size of each evidence chunk in bytes")
	flag.IntVar(&cfg.Telemetry, "telemetry", 3, "Encrypted heartbeat telemetry probes per agent")
	flag.IntVar(&cfg.PoolMaxConns, "pool-max-conns", 25, "PostgreSQL / simulated connection pool max conns")
	flag.DurationVar(&cfg.SimDBRTT, "sim-db-rtt", 0, "Optional calibrated DB round-trip delay in wire-memory mode (e.g. 200us)")
	flag.StringVar(&cfg.DBHost, "db-host", store.DefaultDBHost, "PostgreSQL host (postgres-5099 mode)")
	flag.IntVar(&cfg.DBPort, "db-port", store.MandatoryDatabasePort, "PostgreSQL port (Strictly 5099 per GEMINI.md)")
	flag.StringVar(&cfg.DBName, "db-name", store.DefaultDBName, "PostgreSQL database name")
	flag.StringVar(&cfg.DBUser, "db-user", store.DefaultDBUser, "PostgreSQL user")
	flag.StringVar(&cfg.DBPass, "db-pass", store.DefaultDBPassword, "PostgreSQL password")
	flag.StringVar(&cfg.DBSSLMode, "db-sslmode", "disable", "PostgreSQL sslmode")
	flag.StringVar(&cfg.Migrations, "migrations-path", "deployments/migrations", "Path to SQL migrations")
	flag.BoolVar(&cfg.JSONOutput, "json", false, "Emit machine-readable JSON output")
	flag.Parse()

	var (
		rep *BenchmarkReport
		err error
	)
	if cfg.Mode == "postgres-5099" {
		rep, err = runPostgresLoadBench(cfg)
	} else {
		rep, err = runWireLoadBench(cfg)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] loadbench failed: %v\n", err)
		os.Exit(1)
	}
	printReport(rep, cfg.JSONOutput)
	if rep.ErrorCount > 0 || !rep.LedgerBlocksVerified || rep.PoolLeakedConns > 0 {
		os.Exit(1)
	}
}
