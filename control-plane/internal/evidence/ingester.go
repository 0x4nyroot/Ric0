package evidence

import (
	"context"
	"encoding/hex"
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
	ErrAttestationFailed       = errors.New("ATTESTATION_FAILED: ephemeral Ed25519 evidence signature verification failed")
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
	TaskID               string
	TotalChunks          uint32
	Chunks               map[uint32][]byte
	AttestationPublicKey []byte
	AttestationSignature []byte
	ReceivedAt           time.Time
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

	// 2. Ephemeral Ed25519 Evidence Attestation Signature Verification
	if len(chunk.AttestationPublicKey) > 0 || len(chunk.AttestationSignature) > 0 {
		if !protocol.VerifyEvidenceAttestation(chunk.AttestationPublicKey, chunk.AttestationSignature, chunk.TaskID, chunk.ChunkIndex, chunk.SHA256Checksum) {
			return nil, ErrAttestationFailed
		}
	}

	// 3. Single-chunk fast path
	if chunk.TotalChunks == 1 {
		meta, _ := json.Marshal(map[string]any{
			"total_chunks": 1,
			"chunk_index":  0,
			"verified":     true,
		})

		art := &store.EvidenceArtifact{
			RunID:                effectiveRunID,
			ArtifactType:         "execution_evidence",
			RawOutput:            string(chunk.Data),
			SHA256Digest:         chunk.SHA256Checksum,
			AttestationPublicKey: chunk.AttestationPublicKey,
			AttestationSignature: chunk.AttestationSignature,
			Metadata:             meta,
			CapturedAt:           time.Now(),
		}

		created, err := e.repo.Create(ctx, art)
		if err != nil {
			return nil, fmt.Errorf("failed saving single-chunk evidence artifact: %w", err)
		}

		if e.ledgerSvc != nil {
			var runIDForLedger string
			if store.IsValidUUID(effectiveRunID) {
				runIDForLedger = effectiveRunID
			}
			payloadStr := art.RawOutput
			attestPubHex := hex.EncodeToString(art.AttestationPublicKey)
			attestSigHex := hex.EncodeToString(art.AttestationSignature)
			if _, err := e.ledgerSvc.RecordAttestedEvent(ctx, runIDForLedger, "EVIDENCE_CAPTURED", art.SHA256Digest, &payloadStr, attestPubHex, attestSigHex); err != nil {
				return nil, fmt.Errorf("failed recording evidence in WORM ledger: %w", err)
			}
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
	if len(chunk.AttestationPublicKey) > 0 {
		buf.AttestationPublicKey = chunk.AttestationPublicKey
		buf.AttestationSignature = chunk.AttestationSignature
	}
	// #nosec G115 - chunk count bounded by TotalChunks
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
		RunID:                effectiveRunID,
		ArtifactType:         "execution_evidence",
		RawOutput:            string(combinedData),
		SHA256Digest:         combinedChecksum,
		AttestationPublicKey: buf.AttestationPublicKey,
		AttestationSignature: buf.AttestationSignature,
		Metadata:             meta,
		CapturedAt:           time.Now(),
	}

	created, err := e.repo.Create(ctx, art)
	if err != nil {
		return nil, fmt.Errorf("failed saving reassembled evidence artifact: %w", err)
	}

	if e.ledgerSvc != nil {
		var runIDForLedger string
		if store.IsValidUUID(effectiveRunID) {
			runIDForLedger = effectiveRunID
		}
		payloadStr := art.RawOutput
		attestPubHex := hex.EncodeToString(art.AttestationPublicKey)
		attestSigHex := hex.EncodeToString(art.AttestationSignature)
		if _, err := e.ledgerSvc.RecordAttestedEvent(ctx, runIDForLedger, "EVIDENCE_CAPTURED", art.SHA256Digest, &payloadStr, attestPubHex, attestSigHex); err != nil {
			return nil, fmt.Errorf("failed recording reassembled evidence in WORM ledger: %w", err)
		}
	}

	return &IngestionResult{
		IsComplete: true,
		Artifact:   created,
		Received:   buf.TotalChunks,
		Total:      buf.TotalChunks,
	}, nil
}

// RecordLifecycleEvent writes an immutable audit block for validation milestones
// (e.g., EVIDENCE_CAPTURED, CLEANUP_VERIFIED, RUN_COMPLETED, SCOPE_VIOLATION).
func (e *EvidenceIngester) RecordLifecycleEvent(ctx context.Context, runID string, eventType string, artifactSHA string, payloadData *string) (*store.AuditLedgerEntry, error) {
	if e.ledgerSvc == nil {
		return nil, nil
	}
	var runIDForLedger string
	if store.IsValidUUID(runID) {
		runIDForLedger = runID
	}
	return e.ledgerSvc.RecordEvent(ctx, runIDForLedger, eventType, artifactSHA, payloadData)
}

// RecordCleanupVerified logs successful cleanup receipt into the WORM ledger.
func (e *EvidenceIngester) RecordCleanupVerified(ctx context.Context, runID string, residualZero bool) (*store.AuditLedgerEntry, error) {
	if e.ledgerSvc == nil {
		return nil, nil
	}
	var runIDForLedger string
	if store.IsValidUUID(runID) {
		runIDForLedger = runID
	}
	msg := fmt.Sprintf("CLEANUP_VERIFIED: zero_residue=%t", residualZero)
	return e.ledgerSvc.RecordEvent(ctx, runIDForLedger, "CLEANUP_VERIFIED", "", &msg)
}

// RecordRunCompleted logs completed run status into the WORM ledger.
func (e *EvidenceIngester) RecordRunCompleted(ctx context.Context, runID string, durationMs int) (*store.AuditLedgerEntry, error) {
	if e.ledgerSvc == nil {
		return nil, nil
	}
	var runIDForLedger string
	if store.IsValidUUID(runID) {
		runIDForLedger = runID
	}
	msg := fmt.Sprintf("RUN_COMPLETED: duration_ms=%d", durationMs)
	return e.ledgerSvc.RecordEvent(ctx, runIDForLedger, "RUN_COMPLETED", "", &msg)
}

// RecordScopeViolation logs fail-closed scope rejection into the WORM ledger.
func (e *EvidenceIngester) RecordScopeViolation(ctx context.Context, runID string, targetIP string, reason string) (*store.AuditLedgerEntry, error) {
	if e.ledgerSvc == nil {
		return nil, nil
	}
	var runIDForLedger string
	if store.IsValidUUID(runID) {
		runIDForLedger = runID
	}
	msg := fmt.Sprintf("SCOPE_VIOLATION: target=%s reason=%s", targetIP, reason)
	return e.ledgerSvc.RecordEvent(ctx, runIDForLedger, "SCOPE_VIOLATION", "", &msg)
}

// VerifyLedgerChain delegates cryptographic verification of the complete ledger chain to LedgerService.
func (e *EvidenceIngester) VerifyLedgerChain(ctx context.Context) error {
	if e.ledgerSvc == nil {
		return errors.New("ledger service is not configured")
	}
	return e.ledgerSvc.VerifyFullChain(ctx, 1000)
}

// VerifyInline executes an inline sliding window verification of the latest ledger blocks.
func (e *EvidenceIngester) VerifyInline(ctx context.Context, windowSize int) error {
	if e.ledgerSvc == nil {
		return errors.New("ledger service is not configured")
	}
	return e.ledgerSvc.InlineVerify(ctx, windowSize)
}
