package evidence

import (
	"context"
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
