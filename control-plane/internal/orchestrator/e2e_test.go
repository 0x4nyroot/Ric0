package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

// memoryAuditLedgerRepo provides an in-memory thread-safe implementation of store.AuditLedgerRepository
// for end-to-end WORM verification tests.
type memoryAuditLedgerRepo struct {
	mu     sync.Mutex
	blocks []store.AuditLedgerEntry
}

func newMemoryAuditLedgerRepo() *memoryAuditLedgerRepo {
	return &memoryAuditLedgerRepo{
		blocks: make([]store.AuditLedgerEntry, 0),
	}
}

func (m *memoryAuditLedgerRepo) AppendBlock(ctx context.Context, entry *store.AuditLedgerEntry) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if entry == nil {
		return 0, fmt.Errorf("%w: entry cannot be nil", store.ErrValidation)
	}

	seqID := uint64(len(m.blocks) + 1)
	entry.SequenceID = seqID
	if entry.BlockTimestamp.IsZero() {
		entry.BlockTimestamp = time.Now().Truncate(time.Microsecond)
	} else {
		entry.BlockTimestamp = entry.BlockTimestamp.Truncate(time.Microsecond)
	}

	m.blocks = append(m.blocks, *entry)
	return seqID, nil
}

func (m *memoryAuditLedgerRepo) ReadChain(ctx context.Context, fromSeq uint64, limit int) ([]store.AuditLedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	result := make([]store.AuditLedgerEntry, 0)
	for _, b := range m.blocks {
		if b.SequenceID >= fromSeq {
			result = append(result, b)
			if limit > 0 && len(result) >= limit {
				break
			}
		}
	}
	return result, nil
}

func (m *memoryAuditLedgerRepo) GetLatestBlock(ctx context.Context) (*store.AuditLedgerEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.blocks) == 0 {
		return nil, store.ErrNotFound
	}
	latest := m.blocks[len(m.blocks)-1]
	return &latest, nil
}

func (m *memoryAuditLedgerRepo) CountBlocks(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return int64(len(m.blocks)), nil
}

// createLiveTCPSessionPair starts an authentic OS-level TCP socket pair on loopback,
// executes stream codec initialization, and returns a live WireSession and client codec.
func createLiveTCPSessionPair(t *testing.T, targetIP string) (*WireSession, *protocol.StreamCodec, []byte, func()) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create live TCP listener: %v", err)
	}
	addr := l.Addr().String()

	sessionKey := make([]byte, 32)
	for i := range sessionKey {
		sessionKey[i] = byte(i + 0x42)
	}

	clientConnChan := make(chan net.Conn, 1)
	serverConnChan := make(chan net.Conn, 1)
	errChan := make(chan error, 2)

	go func() {
		c, err := l.Accept()
		if err != nil {
			errChan <- err
			return
		}
		serverConnChan <- c
	}()

	go func() {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			errChan <- err
			return
		}
		clientConnChan <- c
	}()

	var serverConn, clientConn net.Conn
	select {
	case serverConn = <-serverConnChan:
	case err := <-errChan:
		t.Fatalf("server accept failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for live TCP server connection")
	}

	select {
	case clientConn = <-clientConnChan:
	case err := <-errChan:
		t.Fatalf("client dial failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for live TCP client connection")
	}

	serverCodec := protocol.NewStreamCodec(serverConn)
	clientCodec := protocol.NewStreamCodec(clientConn)

	sAddr, _ := net.ResolveTCPAddr("tcp", targetIP+":54321")
	connWrapper := &addrOverrideConn{Conn: serverConn, remoteAddr: sAddr}

	sess := NewWireSession(
		fmt.Sprintf("live-tcp-%s-%d", targetIP, time.Now().UnixNano()),
		connWrapper,
		serverCodec,
		sessionKey,
		1,
		5*time.Second,
		5*time.Second,
	)

	teardown := func() {
		_ = sess.Close()
		_ = clientConn.Close()
		_ = l.Close()
	}

	return sess, clientCodec, sessionKey, teardown
}

// TestE2E_FullLifecycle_LiveTCP_WithWORMVerification verifies the complete end-to-end
// validation execution lifecycle over a live TCP connection:
// Gatekeeper Scope Auth -> Ed25519 Token Signing -> Priority Queue -> Worker Dispatch
// -> Live TCP Wire Protocol v3 -> Runner Execution -> Evidence Stream -> Ingestion
// -> WORM Audit Ledger Cryptographic Continuity -> Cleanup Order -> Zero Residue Verification
// -> Clean Termination.
func TestE2E_FullLifecycle_LiveTCP_WithWORMVerification(t *testing.T) {
	ctx := context.Background()

	// 1. Storage & Repositories Setup
	runRepo := newMockValidationRunRepo()
	scopeRepo := &mockScopeRepo{scopes: make(map[string]*store.Scope)}
	scopeRepo.scopes["scope-e2e-live"] = &store.Scope{
		ID:           "scope-e2e-live",
		AllowedCIDRs: []string{"192.168.1.0/24", "127.0.0.1/32"},
	}

	evidenceRepo := newMockEvidenceArtifactRepo()
	ledgerRepo := newMemoryAuditLedgerRepo()
	ledgerSvc := evidence.NewLedgerService(ledgerRepo)

	// Ensure WORM Genesis Block
	genesis, err := ledgerSvc.EnsureGenesis(ctx)
	if err != nil {
		t.Fatalf("failed ensuring genesis block: %v", err)
	}
	if genesis.SequenceID != 1 {
		t.Fatalf("expected genesis sequence 1, got %d", genesis.SequenceID)
	}

	ingester := evidence.NewEvidenceIngester(evidenceRepo, ledgerSvc)
	lifecycleMgr := NewSessionLifecycleManager(runRepo, ingester)

	// 2. Cryptographic Token Signer & Scope Engine
	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	signer, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed to generate token signer: %v", err)
	}

	queue := jobqueue.NewPriorityJobQueue(100)

	_, privKey, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed to generate Ed25519 master key: %v", err)
	}

	dispatcher, err := NewWireDispatcher(DispatcherConfig{
		MasterPrivKey: privKey,
	})
	if err != nil {
		t.Fatalf("failed to initialize wire dispatcher: %v", err)
	}

	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     queue,
		RunRepo:      runRepo,
		Dispatcher:   dispatcher,
	})
	if err != nil {
		t.Fatalf("failed to initialize orchestrator: %v", err)
	}

	// 3. Establish Live TCP Socket Pair
	targetIP := "192.168.1.150"
	sess, clientCodec, sessionKey, teardown := createLiveTCPSessionPair(t, targetIP)
	defer teardown()

	dispatcher.RegisterSession(sess)

	// 4. Client Goroutine simulating C Ephemeral Runner over live TCP
	evidencePayload := []byte("COMMAND_OUTPUT: E2E_LIVE_TCP_VALIDATION_PASSED\nRESIDUAL: NONE\n")
	evidenceChecksum := protocol.ComputeEvidenceChecksum(evidencePayload)
	runnerDone := make(chan struct{})

	go func() {
		defer close(runnerDone)

		// A. Read FRAME_TASK_ASSIGN
		taskFrame, err := clientCodec.ReadFrame()
		if err != nil {
			t.Errorf("runner: failed reading task assign frame: %v", err)
			return
		}
		if taskFrame.Header.FrameType != protocol.FrameTaskAssign {
			t.Errorf("runner: expected FrameTaskAssign (0x04), got 0x%02X", taskFrame.Header.FrameType)
			return
		}

		decTask, err := protocol.DecryptPayload(sessionKey, taskFrame.Header.Nonce[:], taskFrame.Payload, taskFrame.Tag, nil)
		if err != nil {
			t.Errorf("runner: failed decrypting task assign: %v", err)
			return
		}

		assignPayload, err := protocol.DecodeJSON[protocol.TaskAssignPayload](decTask)
		if err != nil {
			t.Errorf("runner: failed decoding task assign JSON: %v", err)
			return
		}

		// Verify scope token JSON
		var tokenClaim scope.ScopeTokenPayload
		var sst scope.SignedScopeToken
		if err := json.Unmarshal(assignPayload.SignedScopeToken, &sst); err == nil && sst.Payload.TaskID != "" {
			tokenClaim = sst.Payload
		} else if err := json.Unmarshal(assignPayload.SignedScopeToken, &tokenClaim); err != nil {
			t.Errorf("runner: invalid scope token JSON: %v", err)
			return
		}
		if tokenClaim.TaskID != assignPayload.TaskID || tokenClaim.TargetIP != targetIP {
			t.Errorf("runner: scope claim mismatch: %+v", tokenClaim)
			return
		}

		// B. Reply FRAME_TASK_ACK (status: ACCEPTED)
		taskAck := &protocol.TaskAckPayload{
			TaskID: assignPayload.TaskID,
			Status: "ACCEPTED",
		}
		ackBytes, _ := protocol.EncodeJSON(taskAck)
		nonceAck := protocol.ConstructRFC8439Nonce(uint32(taskFrame.Header.StreamID), true, 1)
		cipherAck, tagAck, err := protocol.EncryptPayload(sessionKey, nonceAck[:], ackBytes, nil)
		if err != nil {
			t.Errorf("runner: failed encrypting task ack: %v", err)
			return
		}
		frameAck := protocol.NewEncryptedFrame(protocol.FrameTaskAck, taskFrame.Header.StreamID, 1, nonceAck, cipherAck, tagAck, 0)
		if err := clientCodec.WriteFrame(frameAck); err != nil {
			t.Errorf("runner: failed writing task ack frame: %v", err)
			return
		}

		// C. Send FRAME_EVIDENCE_STREAM
		chunk := &protocol.EvidenceChunkPayload{
			TaskID:         assignPayload.TaskID,
			ChunkIndex:     0,
			TotalChunks:    1,
			IsLastChunk:    true,
			SHA256Checksum: evidenceChecksum,
			Data:           evidencePayload,
		}
		chunkBytes, _ := protocol.EncodeJSON(chunk)
		nonceEv := protocol.ConstructRFC8439Nonce(uint32(taskFrame.Header.StreamID), true, 2)
		cipherEv, tagEv, err := protocol.EncryptPayload(sessionKey, nonceEv[:], chunkBytes, nil)
		if err != nil {
			t.Errorf("runner: failed encrypting evidence chunk: %v", err)
			return
		}
		frameEv := protocol.NewEncryptedFrame(protocol.FrameEvidenceStream, taskFrame.Header.StreamID, 2, nonceEv, cipherEv, tagEv, protocol.FlagLastChunk)
		if err := clientCodec.WriteFrame(frameEv); err != nil {
			t.Errorf("runner: failed writing evidence frame: %v", err)
			return
		}

		// D. Await FRAME_CLEANUP_ORDER
		clnFrame, err := clientCodec.ReadFrame()
		if err != nil {
			t.Errorf("runner: failed reading cleanup order frame: %v", err)
			return
		}
		if clnFrame.Header.FrameType != protocol.FrameCleanupOrder {
			t.Errorf("runner: expected FrameCleanupOrder (0x07), got 0x%02X", clnFrame.Header.FrameType)
			return
		}

		// E. Execute In-Situ Zero Residue check & Reply FRAME_CLEANUP_ACK
		clnAck := &protocol.CleanupAckPayload{
			TaskID:       assignPayload.TaskID,
			Success:      true,
			ResidualZero: true,
		}
		clnAckBytes, _ := protocol.EncodeJSON(clnAck)
		nonceClnAck := protocol.ConstructRFC8439Nonce(uint32(taskFrame.Header.StreamID), true, 3)
		cipherClnAck, tagClnAck, err := protocol.EncryptPayload(sessionKey, nonceClnAck[:], clnAckBytes, nil)
		if err != nil {
			t.Errorf("runner: failed encrypting cleanup ack: %v", err)
			return
		}
		frameClnAck := protocol.NewEncryptedFrame(protocol.FrameCleanupAck, taskFrame.Header.StreamID, 3, nonceClnAck, cipherClnAck, tagClnAck, 0)
		if err := clientCodec.WriteFrame(frameClnAck); err != nil {
			t.Errorf("runner: failed writing cleanup ack frame: %v", err)
			return
		}

		// F. Await FRAME_TERMINATE
		termFrame, err := clientCodec.ReadFrame()
		if err != nil {
			t.Errorf("runner: failed reading terminate frame: %v", err)
			return
		}
		if termFrame.Header.FrameType != protocol.FrameTerminate {
			t.Errorf("runner: expected FrameTerminate (0x09), got 0x%02X", termFrame.Header.FrameType)
			return
		}
	}()

	// 5. Submit Validation Request
	startRes, err := orch.StartValidation(ctx, StartValidationRequest{
		CampaignID: "camp-live-e2e",
		TargetID:   "target-live-01",
		ScopeID:    "scope-e2e-live",
		TargetIP:   targetIP,
		PluginID:   "plugin-audit-recon",
		Priority:   jobqueue.PriorityHigh,
		Payload:    []byte("echo 'test'"),
		Timeout:    10 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartValidation failed: %v", err)
	}

	runID := startRes.RunID
	if startRes.CurrentState != statemachine.StateQueued {
		t.Fatalf("expected state STATE_QUEUED, got %s", startRes.CurrentState)
	}

	// 6. Execute Dispatched Job
	job, err := queue.Pop(ctx)
	if err != nil || job.RunID != runID {
		t.Fatalf("expected job %s in queue, err: %v", runID, err)
	}

	if err := orch.ExecuteJob(ctx, job); err != nil {
		t.Fatalf("ExecuteJob failed: %v", err)
	}

	// 7. Coordinate Session Lifecycle
	pfsm, ok := orch.GetRunFSM(runID)
	if !ok {
		t.Fatalf("FSM for run %s not found in orchestrator", runID)
	}

	if pfsm.CurrentState() != statemachine.StateRunning {
		t.Fatalf("expected FSM to be STATE_RUNNING, got %s", pfsm.CurrentState())
	}

	art, err := lifecycleMgr.CoordinateRunLifecycle(ctx, runID, pfsm, sess)
	if err != nil {
		t.Fatalf("CoordinateRunLifecycle failed: %v", err)
	}

	<-runnerDone

	// 8. Verify Execution and Artifact Integrity
	if art == nil {
		t.Fatal("expected non-nil evidence artifact")
	}
	if art.SHA256Digest != evidenceChecksum {
		t.Fatalf("artifact checksum mismatch: expected %s, got %s", evidenceChecksum, art.SHA256Digest)
	}
	if art.RawOutput != string(evidencePayload) {
		t.Fatalf("artifact raw output mismatch")
	}

	// Verify terminal FSM state is STATE_COMPLETED
	if pfsm.CurrentState() != statemachine.StateCompleted {
		t.Fatalf("expected FSM to reach STATE_COMPLETED, got %s", pfsm.CurrentState())
	}
	if runRepo.states[runID] != statemachine.StateCompleted {
		t.Fatalf("expected DB state to reach STATE_COMPLETED, got %s", runRepo.states[runID])
	}

	// 9. Cryptographic Audit Ledger Verification (Zero-Tamper Hash Continuity)
	if err := ingester.VerifyLedgerChain(ctx); err != nil {
		t.Fatalf("WORM audit ledger chain verification failed: %v", err)
	}

	if err := ledgerSvc.VerifyFullChain(ctx, 10); err != nil {
		t.Fatalf("full ledger chain verification failed: %v", err)
	}

	count, err := ledgerRepo.CountBlocks(ctx)
	if err != nil || count < 2 {
		t.Fatalf("expected at least 2 ledger blocks (genesis + evidence), got %d (err: %v)", count, err)
	}

	latestBlock, err := ledgerRepo.GetLatestBlock(ctx)
	if err != nil {
		t.Fatalf("failed retrieving latest block: %v", err)
	}
	if latestBlock.EventType != "EVIDENCE_CAPTURED" {
		t.Fatalf("expected latest block event type EVIDENCE_CAPTURED, got %s", latestBlock.EventType)
	}
	if latestBlock.ArtifactSHA != evidenceChecksum {
		t.Fatalf("expected latest block SHA to match %s, got %s", evidenceChecksum, latestBlock.ArtifactSHA)
	}
	if latestBlock.PrevBlockHash != genesis.CurrentBlockHash {
		t.Fatalf("hash chain broken: block prev_hash %s != genesis hash %s", latestBlock.PrevBlockHash, genesis.CurrentBlockHash)
	}
}

// TestE2E_FailClosed_ScopeViolation strictly enforces GEMINI.md Rule 6:
// Kapsam dışı tek bir test dahi kuyruğa alınamaz ve yürütülemez.
func TestE2E_FailClosed_ScopeViolation(t *testing.T) {
	ctx := context.Background()

	runRepo := newMockValidationRunRepo()
	scopeRepo := &mockScopeRepo{scopes: make(map[string]*store.Scope)}
	scopeRepo.scopes["scope-strict-internal"] = &store.Scope{
		ID:           "scope-strict-internal",
		AllowedCIDRs: []string{"192.168.10.0/24"},
	}

	scopeSvc := scope.NewScopeService(scopeRepo, nil)
	signer, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("failed to generate token signer: %v", err)
	}

	queue := jobqueue.NewPriorityJobQueue(50)
	_, privKey, _ := protocol.GenerateEd25519KeyPair()
	dispatcher, _ := NewWireDispatcher(DispatcherConfig{MasterPrivKey: privKey})

	orch, err := NewOrchestrator(OrchestratorConfig{
		ScopeService: scopeSvc,
		TokenSigner:  signer,
		JobQueue:     queue,
		RunRepo:      runRepo,
		Dispatcher:   dispatcher,
	})
	if err != nil {
		t.Fatalf("failed initializing orchestrator: %v", err)
	}

	// Attempt validation against unauthorized IP
	unauthorizedIP := "10.99.99.99"
	_, err = orch.StartValidation(ctx, StartValidationRequest{
		CampaignID: "camp-violation",
		TargetID:   "target-ext",
		ScopeID:    "scope-strict-internal",
		TargetIP:   unauthorizedIP,
		PluginID:   "plugin-dos",
		Priority:   jobqueue.PriorityEmergency,
	})

	if err == nil {
		t.Fatal("expected fail-closed SCOPE_VIOLATION error, got nil")
	}

	// Must verify zero queued jobs
	if queue.Len() != 0 {
		t.Fatalf("security violation: out-of-scope job was added to queue (len=%d)", queue.Len())
	}

	// Verify all runs in repo are aborted
	for id, st := range runRepo.states {
		if st != statemachine.StateAborted {
			t.Fatalf("expected run %s to be aborted, got %s", id, st)
		}
	}
}

// TestE2E_FailClosed_ResidueDetected enforces GEMINI.md Rule 2.4 & Rule 5.3:
// If residual artifacts are detected, the validation must fail immediately and
// not report a false completion.
func TestE2E_FailClosed_ResidueDetected(t *testing.T) {
	ctx := context.Background()

	runRepo := newMockValidationRunRepo()
	runID := "run-residue-01"
	runRepo.runs[runID] = &store.ValidationRun{ID: runID, CurrentState: statemachine.StatePending}
	runRepo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, runRepo)
	if err != nil {
		t.Fatalf("failed to create FSM: %v", err)
	}
	_ = pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
	_ = pfsm.TransitionTo(ctx, statemachine.StateQueued)
	_ = pfsm.TransitionTo(ctx, statemachine.StateDispatched)
	_ = pfsm.TransitionTo(ctx, statemachine.StateRunning)

	targetIP := "192.168.1.188"
	sess, clientCodec, sessionKey, teardown := createLiveTCPSessionPair(t, targetIP)
	defer teardown()

	evidenceRepo := newMockEvidenceArtifactRepo()
	ingester := evidence.NewEvidenceIngester(evidenceRepo, nil)
	lifecycleMgr := NewSessionLifecycleManager(runRepo, ingester)

	go func() {
		// 1. Send Evidence
		chunk := &protocol.EvidenceChunkPayload{
			TaskID:         runID,
			ChunkIndex:     0,
			TotalChunks:    1,
			IsLastChunk:    true,
			SHA256Checksum: protocol.ComputeEvidenceChecksum([]byte("TEMP")),
			Data:           []byte("TEMP"),
		}
		chunkBytes, _ := protocol.EncodeJSON(chunk)
		nonce1 := protocol.ConstructRFC8439Nonce(1, true, 1)
		c1, t1, _ := protocol.EncryptPayload(sessionKey, nonce1[:], chunkBytes, nil)
		_ = clientCodec.WriteFrame(protocol.NewEncryptedFrame(protocol.FrameEvidenceStream, 1, 1, nonce1, c1, t1, protocol.FlagLastChunk))

		// 2. Read Cleanup Order
		_, _ = clientCodec.ReadFrame()

		// 3. Send Cleanup ACK with residual_zero = false (Residue detected!)
		clnAck := &protocol.CleanupAckPayload{
			TaskID:       runID,
			Success:      true,
			ResidualZero: false, // Residue detected!
			ErrorMessage: "residual temporary file remains in /tmp",
		}
		clnAckBytes, _ := protocol.EncodeJSON(clnAck)
		nonce2 := protocol.ConstructRFC8439Nonce(1, true, 2)
		c2, t2, _ := protocol.EncryptPayload(sessionKey, nonce2[:], clnAckBytes, nil)
		_ = clientCodec.WriteFrame(protocol.NewEncryptedFrame(protocol.FrameCleanupAck, 1, 2, nonce2, c2, t2, 0))
	}()

	_, err = lifecycleMgr.CoordinateRunLifecycle(ctx, runID, pfsm, sess)
	if err == nil {
		t.Fatal("expected error due to residual footprint, got nil")
	}

	// Must fail-closed: final state cannot be STATE_COMPLETED
	if pfsm.CurrentState() == statemachine.StateCompleted {
		t.Fatal("critical policy violation: run with residue marked as STATE_COMPLETED")
	}
	if pfsm.CurrentState() != statemachine.StateFailed {
		t.Fatalf("expected state STATE_FAILED, got %s", pfsm.CurrentState())
	}
}

// TestE2E_PostgreSQL5099_ConnectionValidation verifies GEMINI.md Rule 4.1:
// PostgreSQL connection configuration strictly rejects any port other than 5099.
func TestE2E_PostgreSQL5099_ConnectionValidation(t *testing.T) {
	// 1. Verify standard port 5432 is strictly rejected
	cfg5432 := store.Config{
		Host:     "127.0.0.1",
		Port:     5432,
		User:     "rric00",
		Password: "password",
		Database: "rric00",
	}
	_, err := store.BuildConnectionString(cfg5432)
	if err == nil {
		t.Fatal("policy violation: store allowed standard port 5432")
	}

	// 2. Verify port 5099 is strictly required and accepted
	cfg5099 := store.Config{
		Host:     "127.0.0.1",
		Port:     5099,
		User:     "rric00",
		Password: "password",
		Database: "rric00",
		SSLMode:  "disable",
	}
	connStr, err := store.BuildConnectionString(cfg5099)
	if err != nil {
		t.Fatalf("valid port 5099 configuration was rejected: %v", err)
	}
	if connStr == "" {
		t.Fatal("expected non-empty connection string for port 5099")
	}
}
