package evidence

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	streamer     *StreamingIngester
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

// NewEvidenceIngesterWithStreamer instantiates an EvidenceIngester with WORM StreamingIngester integration.
func NewEvidenceIngesterWithStreamer(repo store.EvidenceArtifactRepository, ledgerSvc *LedgerService, streamer *StreamingIngester) *EvidenceIngester {
	return &EvidenceIngester{
		repo:         repo,
		validator:    NewValidator(),
		ledgerSvc:    ledgerSvc,
		streamer:     streamer,
		reassemblies: make(map[string]*ReassemblyBuffer),
	}
}

// SetStreamer configures the WORM StreamingIngester backend.
func (e *EvidenceIngester) SetStreamer(streamer *StreamingIngester) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.streamer = streamer
}

// Streamer returns the active WORM StreamingIngester, if configured.
func (e *EvidenceIngester) Streamer() *StreamingIngester {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.streamer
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
		var rawOutput string
		var wormResult *WORMUploadResult
		if e.streamer != nil {
			res, err := e.streamer.IngestEvidenceStream(ctx, effectiveRunID, "execution_evidence", bytes.NewReader(chunk.Data), chunk.SHA256Checksum)
			if err != nil {
				return nil, fmt.Errorf("WORM streaming ingestion failed: %w", err)
			}
			wormResult = res
			rawOutput = "" // Zero-copy decouple: BLOB removed from database row
		} else {
			rawOutput = string(chunk.Data)
		}

		metaMap := map[string]any{
			"total_chunks": 1,
			"chunk_index":  0,
			"verified":     true,
		}
		if wormResult != nil {
			metaMap["storage_backend"] = "s3_worm"
			metaMap["bucket_name"] = wormResult.BucketName
			metaMap["object_key"] = wormResult.ObjectKey
			metaMap["size_bytes"] = wormResult.Size
			metaMap["s3_etag"] = wormResult.ETag
			metaMap["worm_retention_until"] = wormResult.RetentionUntil
			metaMap["worm_lock_mode"] = "COMPLIANCE"
		}
		meta, _ := json.Marshal(metaMap)

		art := &store.EvidenceArtifact{
			RunID:                effectiveRunID,
			ArtifactType:         "execution_evidence",
			RawOutput:            rawOutput,
			SHA256Digest:         chunk.SHA256Checksum,
			AttestationPublicKey: chunk.AttestationPublicKey,
			AttestationSignature: chunk.AttestationSignature,
			Metadata:             meta,
			CapturedAt:           time.Now(),
		}
		if wormResult != nil {
			art.SetWORMDefaults(wormResult.BucketName, wormResult.ObjectKey, wormResult.ETag, wormResult.Size, 365)
			art.WORMRetentionUntil = wormResult.RetentionUntil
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
			if wormResult != nil {
				payloadStr = fmt.Sprintf("s3://%s/%s", wormResult.BucketName, wormResult.ObjectKey)
			}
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
		e.mu.Unlock()
		return nil, fmt.Errorf("%w: expected %d, got %d",
			ErrInconsistentTotalChunks, buf.TotalChunks, chunk.TotalChunks)
	}

	if _, dup := buf.Chunks[chunk.ChunkIndex]; dup {
		e.mu.Unlock()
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
		total := buf.TotalChunks
		e.mu.Unlock()
		return &IngestionResult{
			IsComplete: false,
			Artifact:   nil,
			Received:   receivedCount,
			Total:      total,
		}, nil
	}

	// All chunks have arrived: concatenate in sequential index order
	var combinedData []byte
	for i := uint32(0); i < buf.TotalChunks; i++ {
		chunkData, ok := buf.Chunks[i]
		if !ok {
			e.mu.Unlock()
			return nil, fmt.Errorf("internal reassembly error: missing chunk %d of %d", i, buf.TotalChunks)
		}
		combinedData = append(combinedData, chunkData...)
	}

	delete(e.reassemblies, effectiveRunID)
	totalChunks := buf.TotalChunks
	attestPubKey := buf.AttestationPublicKey
	attestSig := buf.AttestationSignature
	e.mu.Unlock()

	combinedChecksum := protocol.ComputeEvidenceChecksum(combinedData)

	var rawOutput string
	var wormResult *WORMUploadResult
	if e.streamer != nil {
		res, err := e.streamer.IngestEvidenceStream(ctx, effectiveRunID, "execution_evidence", bytes.NewReader(combinedData), combinedChecksum)
		if err != nil {
			return nil, fmt.Errorf("WORM streaming ingestion failed: %w", err)
		}
		wormResult = res
		rawOutput = ""
	} else {
		rawOutput = string(combinedData)
	}

	metaMap := map[string]any{
		"total_chunks":  totalChunks,
		"reconstructed": true,
		"verified":      true,
	}
	if wormResult != nil {
		metaMap["storage_backend"] = "s3_worm"
		metaMap["bucket_name"] = wormResult.BucketName
		metaMap["object_key"] = wormResult.ObjectKey
		metaMap["size_bytes"] = wormResult.Size
		metaMap["s3_etag"] = wormResult.ETag
		metaMap["worm_retention_until"] = wormResult.RetentionUntil
		metaMap["worm_lock_mode"] = "COMPLIANCE"
	}
	meta, _ := json.Marshal(metaMap)

	art := &store.EvidenceArtifact{
		RunID:                effectiveRunID,
		ArtifactType:         "execution_evidence",
		RawOutput:            rawOutput,
		SHA256Digest:         combinedChecksum,
		AttestationPublicKey: attestPubKey,
		AttestationSignature: attestSig,
		Metadata:             meta,
		CapturedAt:           time.Now(),
	}
	if wormResult != nil {
		art.SetWORMDefaults(wormResult.BucketName, wormResult.ObjectKey, wormResult.ETag, wormResult.Size, 365)
		art.WORMRetentionUntil = wormResult.RetentionUntil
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
		if wormResult != nil {
			payloadStr = fmt.Sprintf("s3://%s/%s", wormResult.BucketName, wormResult.ObjectKey)
		}
		attestPubHex := hex.EncodeToString(art.AttestationPublicKey)
		attestSigHex := hex.EncodeToString(art.AttestationSignature)
		if _, err := e.ledgerSvc.RecordAttestedEvent(ctx, runIDForLedger, "EVIDENCE_CAPTURED", art.SHA256Digest, &payloadStr, attestPubHex, attestSigHex); err != nil {
			return nil, fmt.Errorf("failed recording reassembled evidence in WORM ledger: %w", err)
		}
	}

	return &IngestionResult{
		IsComplete: true,
		Artifact:   created,
		Received:   totalChunks,
		Total:      totalChunks,
	}, nil
}

// IngestEvidenceStreamDirect accepts an io.Reader stream for full zero-copy streaming of large forensic evidence
// directly into the WORM vault and stores the resulting artifact metadata in the repository and audit ledger.
func (e *EvidenceIngester) IngestEvidenceStreamDirect(
	ctx context.Context,
	runID string,
	artifactType string,
	stream io.Reader,
	expectedSHA256 string,
	attestPubKey, attestSig []byte,
) (*IngestionResult, error) {
	if e.repo == nil {
		return nil, ErrNilEvidenceRepo
	}
	if e.streamer == nil {
		return nil, errors.New("streaming ingester is not configured on EvidenceIngester")
	}
	if stream == nil {
		return nil, ErrNilChunk
	}

	effectiveRunID := runID
	if effectiveRunID == "" {
		effectiveRunID = "system"
	}
	if artifactType == "" {
		artifactType = "execution_evidence"
	}

	// Attestation verification if keys/signature provided
	if len(attestPubKey) > 0 || len(attestSig) > 0 {
		if expectedSHA256 != "" && !protocol.VerifyEvidenceAttestation(attestPubKey, attestSig, effectiveRunID, 0, expectedSHA256) {
			return nil, ErrAttestationFailed
		}
	}

	res, err := e.streamer.IngestEvidenceStream(ctx, effectiveRunID, artifactType, stream, expectedSHA256)
	if err != nil {
		if errors.Is(err, ErrChecksumMismatch) && e.ledgerSvc != nil {
			var runIDForLedger string
			if store.IsValidUUID(effectiveRunID) {
				runIDForLedger = effectiveRunID
			}
			failMsg := fmt.Sprintf("CORRUPTED_EVIDENCE_REJECTED: expected=%s, err=%v", expectedSHA256, err)
			_, _ = e.ledgerSvc.RecordEvent(ctx, runIDForLedger, "CORRUPTED_EVIDENCE_REJECTED", expectedSHA256, &failMsg)
		}
		return nil, fmt.Errorf("WORM streaming failed: %w", err)
	}

	metaMap := map[string]any{
		"storage_backend":      "s3_worm",
		"bucket_name":          res.BucketName,
		"object_key":           res.ObjectKey,
		"size_bytes":           res.Size,
		"s3_etag":              res.ETag,
		"worm_retention_until": res.RetentionUntil,
		"worm_lock_mode":       "COMPLIANCE",
		"stream_direct":        true,
	}
	meta, _ := json.Marshal(metaMap)

	art := &store.EvidenceArtifact{
		RunID:                effectiveRunID,
		ArtifactType:         artifactType,
		RawOutput:            "", // Zero-copy decouple
		SHA256Digest:         res.SHA256Digest,
		AttestationPublicKey: attestPubKey,
		AttestationSignature: attestSig,
		Metadata:             meta,
		CapturedAt:           time.Now(),
	}
	art.SetWORMDefaults(res.BucketName, res.ObjectKey, res.ETag, res.Size, 365)
	art.WORMRetentionUntil = res.RetentionUntil

	created, err := e.repo.Create(ctx, art)
	if err != nil {
		return nil, fmt.Errorf("failed saving direct stream evidence artifact: %w", err)
	}

	if e.ledgerSvc != nil {
		var runIDForLedger string
		if store.IsValidUUID(effectiveRunID) {
			runIDForLedger = effectiveRunID
		}
		payloadRef := fmt.Sprintf("s3://%s/%s", res.BucketName, res.ObjectKey)
		attestPubHex := hex.EncodeToString(attestPubKey)
		attestSigHex := hex.EncodeToString(attestSig)
		if _, err := e.ledgerSvc.RecordAttestedEvent(ctx, runIDForLedger, "EVIDENCE_CAPTURED", art.SHA256Digest, &payloadRef, attestPubHex, attestSigHex); err != nil {
			return nil, fmt.Errorf("failed recording direct stream evidence in WORM ledger: %w", err)
		}
	}

	return &IngestionResult{
		IsComplete: true,
		Artifact:   created,
		Received:   1,
		Total:      1,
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
