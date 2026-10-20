package orchestrator

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type mockEvidenceArtifactRepo struct {
	mu        sync.Mutex
	artifacts map[string]*store.EvidenceArtifact
	byRunID   map[string][]*store.EvidenceArtifact
	seq       int
}

func newMockEvidenceArtifactRepo() *mockEvidenceArtifactRepo {
	return &mockEvidenceArtifactRepo{
		artifacts: make(map[string]*store.EvidenceArtifact),
		byRunID:   make(map[string][]*store.EvidenceArtifact),
	}
}

func (m *mockEvidenceArtifactRepo) Create(ctx context.Context, artifact *store.EvidenceArtifact) (*store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	cp := *artifact
	cp.ID = fmt.Sprintf("art-%04d", m.seq)
	if cp.CapturedAt.IsZero() {
		cp.CapturedAt = time.Now()
	}
	m.artifacts[cp.ID] = &cp
	m.byRunID[cp.RunID] = append(m.byRunID[cp.RunID], &cp)
	return &cp, nil
}

func (m *mockEvidenceArtifactRepo) GetByID(ctx context.Context, id string) (*store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return a, nil
}

func (m *mockEvidenceArtifactRepo) GetByRunID(ctx context.Context, runID string) ([]store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.byRunID[runID]
	res := make([]store.EvidenceArtifact, len(list))
	for i, a := range list {
		res[i] = *a
	}
	return res, nil
}

func (m *mockEvidenceArtifactRepo) GetBySHA256(ctx context.Context, digest string) ([]store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var res []store.EvidenceArtifact
	for _, a := range m.artifacts {
		if a.SHA256Digest == digest {
			res = append(res, *a)
		}
	}
	return res, nil
}

func (m *mockEvidenceArtifactRepo) CountByRunID(ctx context.Context, runID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.byRunID[runID])), nil
}

func (m *mockEvidenceArtifactRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.artifacts, id)
	return nil
}

func (m *mockEvidenceArtifactRepo) ListRecent(ctx context.Context, limit int) ([]store.EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	var res []store.EvidenceArtifact
	for _, a := range m.artifacts {
		res = append(res, *a)
		if len(res) >= limit {
			break
		}
	}
	return res, nil
}

func TestSessionLifecycleManager_HappyPath(t *testing.T) {
	ctx := context.Background()
	runRepo := newMockValidationRunRepo()

	runID := "run-bridge-01"
	runRepo.runs[runID] = &store.ValidationRun{ID: runID, CurrentState: statemachine.StatePending}
	runRepo.states[runID] = statemachine.StatePending

	pfsm, err := statemachine.NewPersistentFSMForRun(runID, runRepo)
	if err != nil {
		t.Fatalf("failed initializing persistent FSM: %v", err)
	}

	// Advance FSM to STATE_RUNNING
	_ = pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
	_ = pfsm.TransitionTo(ctx, statemachine.StateQueued)
	_ = pfsm.TransitionTo(ctx, statemachine.StateDispatched)
	if err := pfsm.TransitionTo(ctx, statemachine.StateRunning); err != nil {
		t.Fatalf("failed setup transition to STATE_RUNNING: %v", err)
	}

	sess, clientCodec, sessionKey := createTestSessionPair(t, "192.168.1.77")

	evidenceRepo := newMockEvidenceArtifactRepo()
	ingester := evidence.NewEvidenceIngester(evidenceRepo, nil)
	mgr := NewSessionLifecycleManager(runRepo, ingester)

	evidenceData := []byte("COMMAND_OUTPUT_SUCCESS")
	evidenceChecksum := protocol.ComputeEvidenceChecksum(evidenceData)

	done := make(chan struct{})
	go func() {
		defer close(done)
		// 1. Runner sends FrameEvidenceStream
		chunk := &protocol.EvidenceChunkPayload{
			TaskID:         runID,
			ChunkIndex:     0,
			TotalChunks:    1,
			IsLastChunk:    true,
			SHA256Checksum: evidenceChecksum,
			Data:           evidenceData,
		}
		chunkBytes, _ := protocol.EncodeJSON(chunk)
		nonce1 := protocol.ConstructRFC8439Nonce(10, true, 1)
		frame1 := protocol.NewEncryptedFrame(protocol.FrameEvidenceStream, 10, 1, nonce1, nil, nil, protocol.FlagLastChunk)
		_ = protocol.EncryptFrame(frame1, chunkBytes, sessionKey)
		if err := clientCodec.WriteFrame(frame1); err != nil {
			t.Errorf("runner failed sending evidence frame: %v", err)
			return
		}

		// 2. Runner reads FrameCleanupOrder
		cleanupFrame, err := clientCodec.ReadFrame()
		if err != nil {
			t.Errorf("runner failed reading cleanup order: %v", err)
			return
		}
		if cleanupFrame.Header.FrameType != protocol.FrameCleanupOrder {
			t.Errorf("expected FrameCleanupOrder, got 0x%02X", cleanupFrame.Header.FrameType)
			return
		}

		// 3. Runner replies FrameCleanupAck
		ack := &protocol.CleanupAckPayload{
			TaskID:       runID,
			Success:      true,
			ResidualZero: true,
		}
		ackBytes, _ := protocol.EncodeJSON(ack)
		nonce2 := protocol.ConstructRFC8439Nonce(10, true, 2)
		frame2 := protocol.NewEncryptedFrame(protocol.FrameCleanupAck, 10, 2, nonce2, nil, nil, 0)
		_ = protocol.EncryptFrame(frame2, ackBytes, sessionKey)
		if err := clientCodec.WriteFrame(frame2); err != nil {
			t.Errorf("runner failed sending cleanup ack: %v", err)
			return
		}

		// 4. Runner reads FrameTerminate
		termFrame, err := clientCodec.ReadFrame()
		if err != nil {
			t.Errorf("runner failed reading terminate frame: %v", err)
			return
		}
		if termFrame.Header.FrameType != protocol.FrameTerminate {
			t.Errorf("expected FrameTerminate, got 0x%02X", termFrame.Header.FrameType)
			return
		}
	}()

	art, err := mgr.CoordinateRunLifecycle(ctx, runID, pfsm, sess)
	if err != nil {
		t.Fatalf("CoordinateRunLifecycle failed: %v", err)
	}

	<-done

	if art == nil {
		t.Fatal("expected non-nil evidence artifact")
	}
	if art.RawOutput != string(evidenceData) {
		t.Fatalf("expected raw output '%s', got '%s'", string(evidenceData), art.RawOutput)
	}

	// Verify terminal FSM state is STATE_COMPLETED
	if pfsm.CurrentState() != statemachine.StateCompleted {
		t.Fatalf("expected FSM to be STATE_COMPLETED, got %s", pfsm.CurrentState())
	}
	if runRepo.states[runID] != statemachine.StateCompleted {
		t.Fatalf("expected DB state to be STATE_COMPLETED, got %s", runRepo.states[runID])
	}
}

func TestSessionLifecycleManager_CleanupFailed(t *testing.T) {
	ctx := context.Background()
	runRepo := newMockValidationRunRepo()

	runID := "run-fail-01"
	runRepo.runs[runID] = &store.ValidationRun{ID: runID, CurrentState: statemachine.StatePending}
	runRepo.states[runID] = statemachine.StatePending

	pfsm, _ := statemachine.NewPersistentFSMForRun(runID, runRepo)
	_ = pfsm.TransitionTo(ctx, statemachine.StateScopeValidating)
	_ = pfsm.TransitionTo(ctx, statemachine.StateQueued)
	_ = pfsm.TransitionTo(ctx, statemachine.StateDispatched)
	_ = pfsm.TransitionTo(ctx, statemachine.StateRunning)

	sess, clientCodec, sessionKey := createTestSessionPair(t, "192.168.1.88")
	evidenceRepo := newMockEvidenceArtifactRepo()
	ingester := evidence.NewEvidenceIngester(evidenceRepo, nil)
	mgr := NewSessionLifecycleManager(runRepo, ingester)

	evidenceData := []byte("DATA")
	checksum := protocol.ComputeEvidenceChecksum(evidenceData)

	go func() {
		// Send evidence
		chunk := &protocol.EvidenceChunkPayload{
			TaskID:         runID,
			ChunkIndex:     0,
			TotalChunks:    1,
			IsLastChunk:    true,
			SHA256Checksum: checksum,
			Data:           evidenceData,
		}
		chunkBytes, _ := protocol.EncodeJSON(chunk)
		nonce1 := protocol.ConstructRFC8439Nonce(10, true, 1)
		frame1 := protocol.NewEncryptedFrame(protocol.FrameEvidenceStream, 10, 1, nonce1, nil, nil, protocol.FlagLastChunk)
		_ = protocol.EncryptFrame(frame1, chunkBytes, sessionKey)
		_ = clientCodec.WriteFrame(frame1)

		// Read cleanup order
		_, _ = clientCodec.ReadFrame()

		// Reply cleanup FAILED
		ack := &protocol.CleanupAckPayload{
			TaskID:       runID,
			Success:      false,
			ResidualZero: false,
			ErrorMessage: "process failed to terminate",
		}
		ackBytes, _ := protocol.EncodeJSON(ack)
		nonce2 := protocol.ConstructRFC8439Nonce(10, true, 2)
		frame2 := protocol.NewEncryptedFrame(protocol.FrameCleanupAck, 10, 2, nonce2, nil, nil, 0)
		_ = protocol.EncryptFrame(frame2, ackBytes, sessionKey)
		_ = clientCodec.WriteFrame(frame2)
	}()

	_, err := mgr.CoordinateRunLifecycle(ctx, runID, pfsm, sess)
	if err == nil {
		t.Fatal("expected error on cleanup failure")
	}

	// Should transition to STATE_FAILED
	if pfsm.CurrentState() != statemachine.StateFailed {
		t.Fatalf("expected FSM to be STATE_FAILED, got %s", pfsm.CurrentState())
	}
}
