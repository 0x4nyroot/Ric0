package orchestrator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type scaleAgentHandle struct {
	agentIP string
	stop    func()
	wg      *sync.WaitGroup
}

func startScaleWireAgent(
	wireAddr string,
	wirePubKey ed25519.PublicKey,
	masterScopePub ed25519.PublicKey,
	agentIP string,
	chunksPerArtifact int,
	chunkBytes int,
	handshakeLatencyOut *time.Duration,
) (*scaleAgentHandle, error) {
	hsStart := time.Now()
	conn, err := net.DialTimeout("tcp", wireAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", wireAddr, err)
	}

	codec := protocol.NewStreamCodec(conn)
	hs, err := protocol.NewClientHandshakeSession(wirePubKey)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	const streamID uint16 = 1
	initFr, err := hs.BuildInitFrame(streamID)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := codec.WriteFrame(initFr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	respFr, err := codec.ReadFrame()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := hs.HandleResp(respFr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	estFr, err := hs.BuildEstablishedFrameWithLocalIPs(streamID, []string{agentIP})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := codec.WriteFrame(estFr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if handshakeLatencyOut != nil {
		*handshakeLatencyOut = time.Since(hsStart)
	}

	attPub, attPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	verifier, err := scope.NewTokenVerifier(masterScopePub)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	if chunksPerArtifact <= 0 {
		chunksPerArtifact = 1
	}
	if chunkBytes <= 0 {
		chunkBytes = 1024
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
			select {
			case <-ctx.Done():
				return
			default:
			}

			fr, readErr := codec.ReadFrame()
			if readErr != nil {
				return
			}
			pt, decErr := protocol.DecryptFrame(fr, hs.SessionKey())
			if decErr != nil {
				return
			}

			switch fr.Header.FrameType {
			case protocol.FrameHeartbeat:
				seq++
				nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
				ack := protocol.NewEncryptedFrame(protocol.FrameHeartbeatAck, streamID, seq, nonce, nil, nil, protocol.FlagEncrypted)
				if err := protocol.EncryptFrame(ack, pt, hs.SessionKey()); err != nil {
					return
				}
				if err := codec.WriteFrame(ack); err != nil {
					return
				}

			case protocol.FrameTaskAssign:
				assign, err := protocol.DecodeJSON[protocol.TaskAssignPayload](pt)
				if err != nil {
					return
				}
				var signedTok scope.SignedScopeToken
				if err := json.Unmarshal(assign.SignedScopeToken, &signedTok); err != nil {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
						TaskID: assign.TaskID, Status: "REJECTED", ErrorMessage: "bad token",
					})
					continue
				}
				tokPayload, err := verifier.VerifyToken(signedTok.RawJSON, signedTok.Signature)
				if err != nil || tokPayload.TargetIP != agentIP {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
						TaskID: assign.TaskID, Status: "REJECTED", ErrorMessage: "SCOPE_VIOLATION",
					})
					continue
				}

				if err := sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
					TaskID: assign.TaskID, Status: "ACCEPTED", Timestamp: time.Now().Unix(),
				}); err != nil {
					return
				}

				for c := 0; c < chunksPerArtifact; c++ {
					buf := make([]byte, chunkBytes)
					copy(buf, []byte(fmt.Sprintf(`{"task":"%s","agent":"%s","chunk":%d}`, assign.TaskID, agentIP, c)))
					sum := sha256.Sum256(buf)
					shaHex := hex.EncodeToString(sum[:])
					sig, signErr := protocol.SignEvidenceAttestation(attPriv, assign.TaskID, uint32(c), shaHex)
					if signErr != nil {
						return
					}
					var flags uint8
					isLast := c == chunksPerArtifact-1
					if isLast {
						flags = protocol.FlagLastChunk
					}
					if err := sendEncrypted(protocol.FrameEvidenceStream, flags, protocol.EvidenceChunkPayload{
						TaskID:               assign.TaskID,
						ChunkIndex:           uint32(c),
						TotalChunks:          uint32(chunksPerArtifact),
						IsLastChunk:          isLast,
						SHA256Checksum:       shaHex,
						Data:                 buf,
						AttestationPublicKey: attPub,
						AttestationSignature: sig,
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
				_ = sendEncrypted(protocol.FrameCleanupAck, 0, protocol.CleanupAckPayload{
					TaskID: tid, Success: true, ResidualZero: true,
				})

			case protocol.FrameTerminate:
				return
			}
		}
	}()

	return &scaleAgentHandle{
		agentIP: agentIP,
		wg:      &wg,
		stop: func() {
			cancel()
			_ = conn.Close()
			wg.Wait()
		},
	}, nil
}

func durationPercentile(sorted []time.Duration, pct int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := len(sorted) * pct / 100
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// TestScale_200ConcurrentAgents_WireTelemetryAndArtifacts empirically measures end-to-end
// Control Plane behavior when 200 Wire Protocol v3 agents connect simultaneously, transmit
// encrypted heartbeat telemetry, and execute multi-chunk attested evidence artifact pipelines.
func TestScale_200ConcurrentAgents_WireTelemetryAndArtifacts(t *testing.T) {
	const (
		numAgents         = 200
		numWorkers        = 64
		telemetryRounds   = 3
		chunksPerArtifact = 2
		chunkBytes        = 2048
	)

	initialGoroutines := runtime.NumGoroutine()
	ctx := context.Background()

	repos := store.NewMemoryRepositories()
	ws, err := repos.Workspaces.Create(ctx, "ws-scale-200", "Rric00 Scale Lab")
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "scale-200-scope",
		AllowedCIDRs:   []string{"10.200.0.0/16"},
		BlacklistedIPs: []string{"10.200.0.1"},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(2 * time.Hour),
		SigningPubkey:  "scale-key",
	})
	if err != nil {
		t.Fatalf("create scope: %v", err)
	}
	camp, err := repos.Campaigns.Create(ctx, &store.Campaign{
		WorkspaceID:  ws.ID,
		Name:         "scale-200-campaign",
		MitreProfile: "T1082",
		Status:       store.CampaignStatusActive,
	})
	if err != nil {
		t.Fatalf("create campaign: %v", err)
	}

	tokenSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("GenerateTokenSigner: %v", err)
	}
	scopeSvc := scope.NewScopeService(repos.Scopes, scope.NewGatekeeper())
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
	ingester := evidence.NewEvidenceIngester(repos.Evidence, ledgerSvc)
	lifecycleMgr := NewSessionLifecycleManager(repos.ValidationRuns, ingester)

	_, wirePriv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	dispatcher, err := NewWireDispatcher(DispatcherConfig{
		ListenAddr:       "127.0.0.1:0",
		MasterPrivKey:    wirePriv,
		HandshakeTimeout: 10 * time.Second,
		WriteTimeout:     10 * time.Second,
		ReadTimeout:      15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWireDispatcher: %v", err)
	}
	if err := dispatcher.Start(); err != nil {
		t.Fatalf("dispatcher.Start: %v", err)
	}
	defer func() { _ = dispatcher.Stop() }()

	wireAddr := dispatcher.ListenAddr()
	wirePub := ed25519.PublicKey(dispatcher.MasterPubKey())

	// Phase 1: Concurrent Handshake Storm (200 agents dialing simultaneously)
	agents := make([]*scaleAgentHandle, numAgents)
	hsLatencies := make([]time.Duration, numAgents)
	agentIPs := make([]string, numAgents)

	var hsWg sync.WaitGroup
	var hsErrCount atomic.Int64
	hsGate := make(chan struct{})
	hsStart := time.Now()

	for i := 0; i < numAgents; i++ {
		idx := i
		agentIP := fmt.Sprintf("10.200.%d.%d", (idx/200)+1, (idx%200)+10)
		agentIPs[idx] = agentIP
		hsWg.Add(1)
		go func() {
			defer hsWg.Done()
			<-hsGate
			var lat time.Duration
			h, dialErr := startScaleWireAgent(wireAddr, wirePub, tokenSigner.PublicKey(), agentIP, chunksPerArtifact, chunkBytes, &lat)
			if dialErr != nil {
				hsErrCount.Add(1)
				t.Errorf("agent %d (%s) handshake failed: %v", idx, agentIP, dialErr)
				return
			}
			hsLatencies[idx] = lat
			agents[idx] = h
		}()
	}
	close(hsGate)
	hsWg.Wait()
	hsElapsed := time.Since(hsStart)

	defer func() {
		for _, a := range agents {
			if a != nil {
				a.stop()
			}
		}
	}()

	if hsErrCount.Load() != 0 {
		t.Fatalf("handshake storm had %d failures", hsErrCount.Load())
	}

	// Wait briefly for dispatcher registration hook completion
	deadline := time.Now().Add(5 * time.Second)
	for dispatcher.ActiveSessionCount() < numAgents && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if dispatcher.ActiveSessionCount() != numAgents {
		t.Fatalf("expected %d active sessions, got %d", numAgents, dispatcher.ActiveSessionCount())
	}

	// Phase 2: Concurrent Telemetry Burst (200 agents * 3 encrypted heartbeat rounds = 600 probes)
	sessions := dispatcher.ListSessions()
	hbLatencies := make([]time.Duration, 0, numAgents*telemetryRounds)
	var hbMu sync.Mutex
	var hbWg sync.WaitGroup
	var hbErrs atomic.Int64
	hbStart := time.Now()

	for _, sess := range sessions {
		s := sess
		hbWg.Add(1)
		go func() {
			defer hbWg.Done()
			for r := 0; r < telemetryRounds; r++ {
				if err := s.SendHeartbeat(); err != nil {
					hbErrs.Add(1)
					return
				}
				rtt, err := s.ReceiveHeartbeatAck()
				if err != nil {
					hbErrs.Add(1)
					return
				}
				hbMu.Lock()
				hbLatencies = append(hbLatencies, rtt)
				hbMu.Unlock()
			}
		}()
	}
	hbWg.Wait()
	hbElapsed := time.Since(hbStart)
	if hbErrs.Load() != 0 {
		t.Fatalf("telemetry burst had %d heartbeat errors", hbErrs.Load())
	}

	// Phase 3: Full Orchestration + Queue + Multi-Chunk Evidence Ingestion + Ledger Pipeline
	q := jobqueue.NewPriorityJobQueue(numAgents * 2)
	limiter := jobqueue.NewTargetLimiter(50.0, 500.0)
	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  tokenSigner,
		JobQueue:     q,
		RunRepo:      repos.ValidationRuns,
		Dispatcher:   dispatcher,
		LifecycleMgr: lifecycleMgr,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}

	var execMu sync.Mutex
	execLatencies := make([]time.Duration, 0, numAgents)
	var completedJobs atomic.Int64
	var failedJobs atomic.Int64

	pool, err := jobqueue.NewWorkerPool(jobqueue.WorkerPoolConfig{
		NumWorkers: numWorkers,
		Queue:      q,
		Limiter:    limiter,
		Handler: jobqueue.JobHandlerFunc(func(ctx context.Context, job *jobqueue.ValidationJob) error {
			t0 := time.Now()
			execErr := orch.ExecuteJob(ctx, job)
			dur := time.Since(t0)
			execMu.Lock()
			execLatencies = append(execLatencies, dur)
			execMu.Unlock()
			if execErr != nil {
				failedJobs.Add(1)
				t.Errorf("ExecuteJob(%s) failed: %v", job.RunID, execErr)
			} else {
				completedJobs.Add(1)
			}
			return execErr
		}),
		MaxBackoff: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorkerPool: %v", err)
	}
	pool.Start()

	targetIDs := make([]string, numAgents)
	for i := 0; i < numAgents; i++ {
		tgt, tgtErr := repos.Targets.Create(ctx, &store.Target{
			ScopeID:   sc.ID,
			IPAddress: net.ParseIP(agentIPs[i]),
			Hostname:  fmt.Sprintf("scale-agent-%03d", i),
			OSType:    "linux",
			Arch:      "x86_64",
		})
		if tgtErr != nil {
			t.Fatalf("create target %d: %v", i, tgtErr)
		}
		targetIDs[i] = tgt.ID
	}

	var admitWg sync.WaitGroup
	var admitErrs atomic.Int64
	runIDs := make([]string, numAgents)
	admitStart := time.Now()
	for i := 0; i < numAgents; i++ {
		idx := i
		admitWg.Add(1)
		go func() {
			defer admitWg.Done()
			res, startErr := orch.StartValidation(ctx, StartValidationRequest{
				CampaignID: camp.ID,
				TargetID:   targetIDs[idx],
				ScopeID:    sc.ID,
				TargetIP:   agentIPs[idx],
				PluginID:   "plugin-mitre-t1082",
				Priority:   jobqueue.Priority(idx % 4),
				Payload:    []byte(`{"mode":"scale"}`),
				Timeout:    15 * time.Second,
			})
			if startErr != nil {
				admitErrs.Add(1)
				t.Errorf("StartValidation %d failed: %v", idx, startErr)
				return
			}
			runIDs[idx] = res.RunID
		}()
	}
	admitWg.Wait()

	waitDeadline := time.Now().Add(30 * time.Second)
	for completedJobs.Load()+failedJobs.Load() < int64(numAgents) && time.Now().Before(waitDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	pipelineElapsed := time.Since(admitStart)
	pool.Stop()

	if admitErrs.Load() != 0 || failedJobs.Load() != 0 || completedJobs.Load() != int64(numAgents) {
		t.Fatalf("pipeline incomplete: admitErrs=%d completed=%d failed=%d (expected %d)",
			admitErrs.Load(), completedJobs.Load(), failedJobs.Load(), numAgents)
	}

	// Verify 100% terminal state, artifact persistence, and unbroken WORM ledger chain
	for i, rid := range runIDs {
		st, err := repos.ValidationRuns.GetState(ctx, rid)
		if err != nil || st != statemachine.StateCompleted {
			t.Fatalf("run %d (%s) state=%s err=%v (want STATE_COMPLETED)", i, rid, st, err)
		}
		arts, err := repos.Evidence.GetByRunID(ctx, rid)
		if err != nil || len(arts) != 1 {
			t.Fatalf("run %d (%s) expected 1 reassembled artifact, got %d (err=%v)", i, rid, len(arts), err)
		}
	}
	if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		t.Fatalf("WORM audit ledger VerifyFullChain failed after 200-agent burst: %v", err)
	}
	totalBlocks, _ := repos.AuditLedger.CountBlocks(ctx)

	sort.Slice(hsLatencies, func(i, j int) bool { return hsLatencies[i] < hsLatencies[j] })
	sort.Slice(hbLatencies, func(i, j int) bool { return hbLatencies[i] < hbLatencies[j] })
	sort.Slice(execLatencies, func(i, j int) bool { return execLatencies[i] < execLatencies[j] })

	qMetrics := q.Metrics()

	t.Logf("=== 200-Agent Real Wire v3 + Telemetry + Artifact Scale Results ===")
	t.Logf("  Handshake Storm (%d agents) : total=%v (%.1f hs/s), P50=%v P95=%v P99=%v",
		numAgents, hsElapsed, float64(numAgents)/hsElapsed.Seconds(),
		durationPercentile(hsLatencies, 50), durationPercentile(hsLatencies, 95), durationPercentile(hsLatencies, 99))
	t.Logf("  Telemetry Burst (%d probes) : total=%v (%.1f hb/s), RTT P50=%v P95=%v P99=%v",
		len(hbLatencies), hbElapsed, float64(len(hbLatencies))/hbElapsed.Seconds(),
		durationPercentile(hbLatencies, 50), durationPercentile(hbLatencies, 95), durationPercentile(hbLatencies, 99))
	t.Logf("  Pipeline (%d runs x %dKB)   : total=%v (%.1f runs/s), QueueWait Avg=%v Max=%v",
		numAgents, chunksPerArtifact*chunkBytes/1024, pipelineElapsed, float64(numAgents)/pipelineElapsed.Seconds(),
		qMetrics.AvgQueueWait, qMetrics.MaxQueueWait)
	t.Logf("  Wire+Ingest+Ledger Latency  : P50=%v P95=%v P99=%v",
		durationPercentile(execLatencies, 50), durationPercentile(execLatencies, 95), durationPercentile(execLatencies, 99))
	t.Logf("  WORM Audit Ledger Blocks    : %d (genesis + %d events, full chain verified)", totalBlocks, numAgents)

	// Close agents cleanly before checking goroutines
	for i, a := range agents {
		if a != nil {
			a.stop()
			agents[i] = nil
		}
	}
	_ = dispatcher.Stop()

	time.Sleep(100 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+4 {
		t.Errorf("goroutine leak after 200-agent scale test: initial=%d final=%d", initialGoroutines, finalGoroutines)
	}
}
