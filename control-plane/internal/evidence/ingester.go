package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

var (
	ErrNilEvidenceRepo         = errors.New("evidence: repository cannot be nil")
	ErrNilChunk                = errors.New("evidence: chunk cannot be nil")
	ErrMismatchedRunID         = errors.New("evidence: chunk task_id does not match run_id")
	ErrDuplicateChunk          = errors.New("evidence: duplicate chunk index received")
	ErrInconsistentTotalChunks = errors.New("evidence: inconsistent total_chunks for run")
)

// IngestionResult contains the outcome of processing an evidence chunk.
type IngestionResult struct {
	IsComplete bool
	Artifact   *store.EvidenceArtifact
	Received   uint32
	Total      uint32
}

// ReassemblyBuffer holds multi-chunk evidence frames until the entire payload is assembled.
type ReassemblyBuffer struct {
	TaskID      string
	TotalChunks uint32
	Chunks      map[uint32][]byte
	ReceivedAt  time.Time
}

// EvidenceIngester validates, reassembles, and persists forensic evidence streams.
type EvidenceIngester struct {
	repo         store.EvidenceArtifactRepository
	validator    *EvidenceValidator
	ledgerSvc    *LedgerService
	mu           sync.Mutex
	reassemblies map[string]*ReassemblyBuffer
}

// NewEvidenceIngester instantiates an EvidenceIngester with repository and optional ledger service.
func NewEvidenceIngester(repo store.EvidenceArtifactRepository, ledgerSvc *LedgerService) *EvidenceIngester {
	return &EvidenceIngester{
		repo:         repo,
		validator:    NewValidator(),
		ledgerSvc:    ledgerSvc,
		reassemblies: make(map[string]*ReassemblyBuffer),
	}
}

// IngestChunk validates a single EvidenceChunkPayload, buffers it if part of a multi-chunk stream,
// or assembles and persists the complete EvidenceArtifact once all chunks are present.
func (e *EvidenceIngester) IngestChunk(ctx context.Context, runID string, chunk *protocol.EvidenceChunkPayload) (*IngestionResult, error) {
	if e.repo == nil {
		return nil, ErrNilEvidenceRepo
	}
	if chunk == nil {
		return nil, ErrNilChunk
	}
	if chunk.TaskID != "" && runID != "" && chunk.TaskID != runID {
		return nil, fmt.Errorf("%w (chunk=%s, run=%s)", ErrMismatchedRunID, chunk.TaskID, runID)
	}

	effectiveRunID := runID
	if effectiveRunID == "" {
		effectiveRunID = chunk.TaskID
	}

	// 1. Strict validation of chunk schema and constant-time SHA-256 integrity
	if err := e.validator.ValidateChunk(chunk); err != nil {
		return nil, fmt.Errorf("chunk validation failed: %w", err)
	}

	// 2. Single-chunk fast path
	if chunk.TotalChunks == 1 {
		meta, _ := json.Marshal(map[string]any{
			"total_chunks": 1,
			"chunk_index":  0,
			"verified":     true,
		})

		art := &store.EvidenceArtifact{
			RunID:        effectiveRunID,
			ArtifactType: "execution_evidence",
			RawOutput:    string(chunk.Data),
			SHA256Digest: chunk.SHA256Checksum,
			Metadata:     meta,
			CapturedAt:   time.Now(),
		}

		created, err := e.repo.Create(ctx, art)
		if err != nil {
			return nil, fmt.Errorf("failed saving single-chunk evidence artifact: %w", err)
		}

		return &IngestionResult{
			IsComplete: true,
			Artifact:   created,
			Received:   1,
			Total:      1,
		}, nil
	}

	// 3. Multi-chunk buffering and reassembly
	e.mu.Lock()
	defer e.mu.Unlock()

	buf, exists := e.reassemblies[effectiveRunID]
	if !exists {
		buf = &ReassemblyBuffer{
			TaskID:      effectiveRunID,
			TotalChunks: chunk.TotalChunks,
			Chunks:      make(map[uint32][]byte),
			ReceivedAt:  time.Now(),
		}
		e.reassemblies[effectiveRunID] = buf
	}

	if buf.TotalChunks != chunk.TotalChunks {
		return nil, fmt.Errorf("%w: expected %d, got %d",
			ErrInconsistentTotalChunks, buf.TotalChunks, chunk.TotalChunks)
	}

	if _, dup := buf.Chunks[chunk.ChunkIndex]; dup {
		return nil, fmt.Errorf("%w: index %d for run %s", ErrDuplicateChunk, chunk.ChunkIndex, effectiveRunID)
	}

	buf.Chunks[chunk.ChunkIndex] = chunk.Data
	receivedCount := uint32(len(buf.Chunks))

	if receivedCount < buf.TotalChunks {
		return &IngestionResult{
			IsComplete: false,
			Artifact:   nil,
			Received:   receivedCount,
			Total:      buf.TotalChunks,
		}, nil
	}

	// All chunks have arrived: concatenate in sequential index order
	var combinedData []byte
	for i := uint32(0); i < buf.TotalChunks; i++ {
		chunkData, ok := buf.Chunks[i]
		if !ok {
			return nil, fmt.Errorf("internal reassembly error: missing chunk %d of %d", i, buf.TotalChunks)
		}
		combinedData = append(combinedData, chunkData...)
	}

	delete(e.reassemblies, effectiveRunID)

	combinedChecksum := protocol.ComputeEvidenceChecksum(combinedData)
	meta, _ := json.Marshal(map[string]any{
		"total_chunks":  buf.TotalChunks,
		"reconstructed": true,
		"verified":      true,
	})

	art := &store.EvidenceArtifact{
		RunID:        effectiveRunID,
		ArtifactType: "execution_evidence",
		RawOutput:    string(combinedData),
		SHA256Digest: combinedChecksum,
		Metadata:     meta,
		CapturedAt:   time.Now(),
	}

	created, err := e.repo.Create(ctx, art)
	if err != nil {
		return nil, fmt.Errorf("failed saving reassembled evidence artifact: %w", err)
	}

	return &IngestionResult{
		IsComplete: true,
		Artifact:   created,
		Received:   buf.TotalChunks,
		Total:      buf.TotalChunks,
	}, nil
}
