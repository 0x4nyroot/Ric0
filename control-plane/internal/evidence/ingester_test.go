package evidence

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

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

	if err := artifact.Validate(); err != nil {
		return nil, err
	}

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

func TestEvidenceIngester_SingleChunk(t *testing.T) {
	ctx := context.Background()
	repo := newMockEvidenceArtifactRepo()
	ingester := NewEvidenceIngester(repo, nil)

	data := []byte("COMMAND_STDOUT_SINGLE_CHUNK_VALIDATION")
	checksum := protocol.ComputeEvidenceChecksum(data)

	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         "run-100",
		ChunkIndex:     0,
		TotalChunks:    1,
		IsLastChunk:    true,
		SHA256Checksum: checksum,
		Data:           data,
	}

	res, err := ingester.IngestChunk(ctx, "run-100", chunk)
	if err != nil {
		t.Fatalf("IngestChunk single-chunk failed: %v", err)
	}

	if !res.IsComplete {
		t.Fatal("expected IsComplete to be true for single-chunk")
	}
	if res.Artifact == nil {
		t.Fatal("expected persisted Artifact in result")
	}
	if res.Artifact.RawOutput != string(data) {
		t.Fatalf("expected RawOutput '%s', got '%s'", string(data), res.Artifact.RawOutput)
	}
	if res.Artifact.SHA256Digest != checksum {
		t.Fatalf("expected SHA256Digest '%s', got '%s'", checksum, res.Artifact.SHA256Digest)
	}

	// Verify in repository
	list, err := repo.GetByRunID(ctx, "run-100")
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 artifact in repository, got %d", len(list))
	}
}

func TestEvidenceIngester_MultiChunkReassembly(t *testing.T) {
	ctx := context.Background()
	repo := newMockEvidenceArtifactRepo()
	ingester := NewEvidenceIngester(repo, nil)

	part0 := []byte("FIRST_PART_OF_OUTPUT;")
	part1 := []byte("SECOND_PART_OF_OUTPUT;")
	part2 := []byte("FINAL_PART_OF_OUTPUT.")

	chunk0 := &protocol.EvidenceChunkPayload{
		TaskID:         "run-multi",
		ChunkIndex:     0,
		TotalChunks:    3,
		IsLastChunk:    false,
		SHA256Checksum: protocol.ComputeEvidenceChecksum(part0),
		Data:           part0,
	}
	chunk1 := &protocol.EvidenceChunkPayload{
		TaskID:         "run-multi",
		ChunkIndex:     1,
		TotalChunks:    3,
		IsLastChunk:    false,
		SHA256Checksum: protocol.ComputeEvidenceChecksum(part1),
		Data:           part1,
	}
	chunk2 := &protocol.EvidenceChunkPayload{
		TaskID:         "run-multi",
		ChunkIndex:     2,
		TotalChunks:    3,
		IsLastChunk:    true,
		SHA256Checksum: protocol.ComputeEvidenceChecksum(part2),
		Data:           part2,
	}

	// Ingest out-of-order: chunk 1, then chunk 0, then chunk 2
	res1, err := ingester.IngestChunk(ctx, "run-multi", chunk1)
	if err != nil || res1.IsComplete {
		t.Fatalf("expected incomplete for chunk 1: err=%v, res=%+v", err, res1)
	}
	if res1.Received != 1 {
		t.Fatalf("expected Received 1, got %d", res1.Received)
	}

	res0, err := ingester.IngestChunk(ctx, "run-multi", chunk0)
	if err != nil || res0.IsComplete {
		t.Fatalf("expected incomplete for chunk 0: err=%v, res=%+v", err, res0)
	}
	if res0.Received != 2 {
		t.Fatalf("expected Received 2, got %d", res0.Received)
	}

	res2, err := ingester.IngestChunk(ctx, "run-multi", chunk2)
	if err != nil {
		t.Fatalf("unexpected error for final chunk: %v", err)
	}
	if !res2.IsComplete {
		t.Fatal("expected IsComplete true after all 3 chunks ingested")
	}

	expectedCombined := append(append(part0, part1...), part2...)
	expectedChecksum := protocol.ComputeEvidenceChecksum(expectedCombined)

	if res2.Artifact.RawOutput != string(expectedCombined) {
		t.Fatalf("expected combined output '%s', got '%s'", string(expectedCombined), res2.Artifact.RawOutput)
	}
	if res2.Artifact.SHA256Digest != expectedChecksum {
		t.Fatalf("expected combined checksum '%s', got '%s'", expectedChecksum, res2.Artifact.SHA256Digest)
	}
}

func TestEvidenceIngester_IntegrityViolations(t *testing.T) {
	ctx := context.Background()
	repo := newMockEvidenceArtifactRepo()
	ingester := NewEvidenceIngester(repo, nil)

	data := []byte("REAL_DATA")
	badChecksum := protocol.ComputeEvidenceChecksum([]byte("TAMPERED_DATA"))

	tamperedChunk := &protocol.EvidenceChunkPayload{
		TaskID:         "run-bad",
		ChunkIndex:     0,
		TotalChunks:    1,
		IsLastChunk:    true,
		SHA256Checksum: badChecksum,
		Data:           data,
	}

	_, err := ingester.IngestChunk(ctx, "run-bad", tamperedChunk)
	if err == nil {
		t.Fatal("expected error on tampered chunk checksum")
	}
}

func TestEvidenceIngester_DuplicateChunk(t *testing.T) {
	ctx := context.Background()
	repo := newMockEvidenceArtifactRepo()
	ingester := NewEvidenceIngester(repo, nil)

	data := []byte("CHUNK_0")
	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         "run-dup",
		ChunkIndex:     0,
		TotalChunks:    2,
		IsLastChunk:    false,
		SHA256Checksum: protocol.ComputeEvidenceChecksum(data),
		Data:           data,
	}

	_, err := ingester.IngestChunk(ctx, "run-dup", chunk)
	if err != nil {
		t.Fatalf("first chunk ingest failed: %v", err)
	}

	// Send duplicate chunk 0
	_, err = ingester.IngestChunk(ctx, "run-dup", chunk)
	if err == nil {
		t.Fatal("expected duplicate chunk error")
	}
}

func TestEvidenceIngester_LedgerIntegration(t *testing.T) {
	ctx := context.Background()
	evidenceRepo := newMockEvidenceArtifactRepo()
	ledgerRepo := newMemoryAuditLedgerRepo()
	ledgerSvc := NewLedgerService(ledgerRepo)
	ingester := NewEvidenceIngester(evidenceRepo, ledgerSvc)

	runUUID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	evidenceData := []byte("COMMAND_EVIDENCE_FOR_WORM_LEDGER")
	checksum := protocol.ComputeEvidenceChecksum(evidenceData)

	chunk := &protocol.EvidenceChunkPayload{
		TaskID:         runUUID,
		ChunkIndex:     0,
		TotalChunks:    1,
		IsLastChunk:    true,
		SHA256Checksum: checksum,
		Data:           evidenceData,
	}

	// 1. Ingest evidence chunk -> should record genesis + EVIDENCE_CAPTURED block
	res, err := ingester.IngestChunk(ctx, runUUID, chunk)
	if err != nil {
		t.Fatalf("IngestChunk failed: %v", err)
	}
	if !res.IsComplete {
		t.Fatal("expected IsComplete true")
	}

	// 2. Record CLEANUP_VERIFIED
	entry1, err := ingester.RecordCleanupVerified(ctx, runUUID, true)
	if err != nil {
		t.Fatalf("RecordCleanupVerified failed: %v", err)
	}
	if entry1.EventType != "CLEANUP_VERIFIED" {
		t.Errorf("expected CLEANUP_VERIFIED, got %s", entry1.EventType)
	}

	// 3. Record RUN_COMPLETED
	entry2, err := ingester.RecordRunCompleted(ctx, runUUID, 150)
	if err != nil {
		t.Fatalf("RecordRunCompleted failed: %v", err)
	}
	if entry2.EventType != "RUN_COMPLETED" {
		t.Errorf("expected RUN_COMPLETED, got %s", entry2.EventType)
	}

	// 4. Record SCOPE_VIOLATION
	entry3, err := ingester.RecordScopeViolation(ctx, runUUID, "10.20.30.40", "out of bounds CIDR")
	if err != nil {
		t.Fatalf("RecordScopeViolation failed: %v", err)
	}
	if entry3.EventType != "SCOPE_VIOLATION" {
		t.Errorf("expected SCOPE_VIOLATION, got %s", entry3.EventType)
	}

	// 5. Verify entire ledger chain integrity
	if err := ingester.VerifyLedgerChain(ctx); err != nil {
		t.Fatalf("VerifyLedgerChain failed: %v", err)
	}

	// 6. Verify inline sliding window
	if err := ingester.VerifyInline(ctx, 10); err != nil {
		t.Fatalf("VerifyInline failed: %v", err)
	}

	// Genesis + Evidence + Cleanup + Completed + ScopeViolation = 5 blocks total
	count, err := ledgerRepo.CountBlocks(ctx)
	if err != nil || count != 5 {
		t.Fatalf("expected 5 total blocks in WORM ledger, got %d (err: %v)", count, err)
	}
}

// TestEvidenceIngester_AttestationVerification tests ephemeral Ed25519 attestation verification in Ingester.
func TestEvidenceIngester_AttestationVerification(t *testing.T) {
	ctx := context.Background()
	repo := newMockEvidenceArtifactRepo()
	ingester := NewEvidenceIngester(repo, nil)

	pub, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair failed: %v", err)
	}

	taskID := "task-attest-run-001"
	data := []byte("process table output: uid=0 gid=0")
	checksum := protocol.ComputeEvidenceChecksum(data)

	sig, err := protocol.SignEvidenceAttestation(priv, taskID, 0, checksum)
	if err != nil {
		t.Fatalf("SignEvidenceAttestation failed: %v", err)
	}

	// 1. Valid attestation chunk must succeed
	validChunk := &protocol.EvidenceChunkPayload{
		TaskID:               taskID,
		ChunkIndex:           0,
		TotalChunks:          1,
		IsLastChunk:          true,
		SHA256Checksum:       checksum,
		Data:                 data,
		AttestationPublicKey: pub,
		AttestationSignature: sig,
	}

	res, err := ingester.IngestChunk(ctx, taskID, validChunk)
	if err != nil {
		t.Fatalf("IngestChunk with valid attestation failed: %v", err)
	}
	if !res.IsComplete {
		t.Fatal("expected result to be complete for single chunk")
	}
	if len(res.Artifact.AttestationPublicKey) != protocol.Ed25519PubKeySize {
		t.Fatalf("Artifact AttestationPublicKey missing or invalid size")
	}
	if len(res.Artifact.AttestationSignature) != protocol.Ed25519SignatureSize {
		t.Fatalf("Artifact AttestationSignature missing or invalid size")
	}

	// 2. Corrupt attestation signature must be strictly rejected with ErrAttestationFailed
	corruptSig := make([]byte, len(sig))
	copy(corruptSig, sig)
	corruptSig[0] ^= 0xFF

	corruptChunk := &protocol.EvidenceChunkPayload{
		TaskID:               taskID,
		ChunkIndex:           0,
		TotalChunks:          1,
		IsLastChunk:          true,
		SHA256Checksum:       checksum,
		Data:                 data,
		AttestationPublicKey: pub,
		AttestationSignature: corruptSig,
	}

	_, err = ingester.IngestChunk(ctx, taskID, corruptChunk)
	if err == nil {
		t.Fatal("expected IngestChunk to fail with corrupt attestation signature, got nil")
	}
	if !errors.Is(err, ErrAttestationFailed) {
		t.Fatalf("expected ErrAttestationFailed, got %v", err)
	}
}
