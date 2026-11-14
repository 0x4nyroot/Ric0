package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

// LedgerService orchestrates the cryptographic WORM audit ledger lifecycle,
// ensuring append-only integrity, deterministic microsecond hashes, and inline verification.
type LedgerService struct {
	repo store.AuditLedgerRepository
	mu   sync.Mutex
}

// NewLedgerService instantiates a new LedgerService with the backing repository.
func NewLedgerService(repo store.AuditLedgerRepository) *LedgerService {
	return &LedgerService{
		repo: repo,
	}
}

// EnsureGenesis verifies the existence of the genesis block; if empty, appends block #1.
func (s *LedgerService) EnsureGenesis(ctx context.Context) (*store.AuditLedgerEntry, error) {
	latest, err := s.repo.GetLatestBlock(ctx)
	if err == nil {
		return latest, nil
	}

	if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("failed to check existing ledger chain: %w", err)
	}

	// Chain is empty, create block #1 (Genesis)
	now := time.Now().Truncate(time.Microsecond)
	genesisHash := ComputeNextLedgerHash(GenesisHash, "system", "SYSTEM_GENESIS", "", now)

	genesis := &store.AuditLedgerEntry{
		EventType:        "SYSTEM_GENESIS",
		PrevBlockHash:    GenesisHash,
		CurrentBlockHash: genesisHash,
		ArtifactSHA:      "",
		BlockTimestamp:   now,
	}

	_, err = s.repo.AppendBlock(ctx, genesis)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize genesis block: %w", err)
	}

	return genesis, nil
}

// RecordEvent records an atomic verification event into the cryptographic WORM ledger.
func (s *LedgerService) RecordEvent(ctx context.Context, runID string, eventType string, artifactSHA string, payloadData *string) (*store.AuditLedgerEntry, error) {
	return s.RecordAttestedEvent(ctx, runID, eventType, artifactSHA, payloadData, "", "")
}

// RecordWORMEvent records an atomic verification event referencing an S3 WORM object URI,
// decoupling BLOB payloads from PostgreSQL 5099 and cryptographically binding attestation metadata.
func (s *LedgerService) RecordWORMEvent(ctx context.Context, runID string, eventType string, artifactSHA string, bucketName, objectKey string, attestPubKey, attestSig string) (*store.AuditLedgerEntry, error) {
	payloadRef := FormatWORMReference(bucketName, objectKey)
	return s.RecordAttestedEvent(ctx, runID, eventType, artifactSHA, &payloadRef, attestPubKey, attestSig)
}

// RecordAttestedEvent records an atomic verification event into the cryptographic WORM ledger,
// cryptographically sealing the ephemeral Ed25519 attestation public key and signature into the block hash.
// Large payload strings (>1024 bytes) are sanitized into cryptographic digests to eliminate WAL/TOAST bloat on PostgreSQL 5099.
func (s *LedgerService) RecordAttestedEvent(ctx context.Context, runID string, eventType string, artifactSHA string, payloadData *string, attestPubKey, attestSig string) (*store.AuditLedgerEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if eventType == "" {
		return nil, fmt.Errorf("%w: event_type cannot be empty", store.ErrValidation)
	}

	if runID != "" && !store.IsValidUUID(runID) {
		return nil, fmt.Errorf("%w: invalid run UUID '%s'", store.ErrValidation, runID)
	}

	// 1. Ensure genesis block exists
	latest, err := s.EnsureGenesis(ctx)
	if err != nil {
		return nil, fmt.Errorf("genesis verification failed: %w", err)
	}

	// 2. Derive next hash (cryptographically sealing attestation metadata if present)
	now := time.Now().Truncate(time.Microsecond)
	runIDForHash := runID
	if runIDForHash == "" {
		runIDForHash = "system"
	}

	nextHash := ComputeNextAttestedLedgerHash(latest.CurrentBlockHash, runIDForHash, eventType, artifactSHA, attestPubKey, attestSig, now)

	var runIDPtr *string
	if runID != "" {
		runIDPtr = &runID
	}

	var sanitizedPayload *string
	if payloadData != nil {
		p := *payloadData
		if len(p) > 1024 {
			// Decouple huge payloads from PostgreSQL 5099 audit_ledger: store reference digest
			pHash := sha256.Sum256([]byte(p))
			digestRef := fmt.Sprintf("blob_ref:sha256=%s:len=%d", hex.EncodeToString(pHash[:]), len(p))
			sanitizedPayload = &digestRef
		} else {
			sanitizedPayload = &p
		}
	}

	entry := &store.AuditLedgerEntry{
		RunID:                runIDPtr,
		EventType:            eventType,
		PrevBlockHash:        latest.CurrentBlockHash,
		CurrentBlockHash:     nextHash,
		ArtifactSHA:          artifactSHA,
		PayloadData:          sanitizedPayload,
		AttestationPublicKey: attestPubKey,
		AttestationSignature: attestSig,
		BlockTimestamp:       now,
	}

	// 3. Append to storage
	_, err = s.repo.AppendBlock(ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("failed to append ledger block: %w", err)
	}

	// 4. Inline sliding-window verification (last 10 blocks)
	if err := s.InlineVerify(ctx, 10); err != nil {
		return nil, fmt.Errorf("post-write inline verification failed: %w", err)
	}

	return entry, nil
}

// InlineVerify reads and verifies the cryptographic continuity of the last windowSize blocks.
func (s *LedgerService) InlineVerify(ctx context.Context, windowSize int) error {
	if windowSize <= 0 {
		windowSize = 10
	}

	latest, err := s.repo.GetLatestBlock(ctx)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("inline verify: failed to get latest block: %w", err)
	}

	var fromSeq uint64 = 1
	if latest.SequenceID > uint64(windowSize) {
		fromSeq = latest.SequenceID - uint64(windowSize) + 1
	}

	entries, err := s.repo.ReadChain(ctx, fromSeq, windowSize+1)
	if err != nil {
		return fmt.Errorf("inline verify: failed to read sliding window: %w", err)
	}

	blocks := entriesToBlocks(entries)
	return verifyChainSlice(blocks, fromSeq == 1)
}

// VerifyFullChain conducts an end-to-end audit scan from the genesis block to the latest block.
// It retrieves blocks in contiguous batches to minimize memory overhead while mathematically
// proving unbroken cryptographic continuity and tamper resistance.
func (s *LedgerService) VerifyFullChain(ctx context.Context, batchSize int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if batchSize <= 0 {
		batchSize = 1000
	}

	totalBlocks, err := s.repo.CountBlocks(ctx)
	if err != nil {
		return fmt.Errorf("verify full chain: failed to count blocks: %w", err)
	}
	if totalBlocks == 0 {
		return nil
	}

	var fromSeq uint64 = 1
	var prevBlock *LedgerBlock

	for {
		entries, err := s.repo.ReadChain(ctx, fromSeq, batchSize)
		if err != nil {
			return fmt.Errorf("verify full chain: failed to read batch starting at seq %d: %w", fromSeq, err)
		}
		if len(entries) == 0 {
			break
		}

		blocks := entriesToBlocks(entries)
		for i := range blocks {
			b := &blocks[i]
			if prevBlock == nil {
				// Must be block #1 (Genesis)
				if b.SequenceID != 1 {
					return fmt.Errorf("LEDGER_BROKEN_CHAIN: first block sequence is %d, expected 1", b.SequenceID)
				}
				if b.PrevBlockHash != GenesisHash {
					return fmt.Errorf("LEDGER_TAMPERED: genesis block prev_hash must be zeroed, got %s", b.PrevBlockHash)
				}
			} else {
				if b.SequenceID <= prevBlock.SequenceID {
					return fmt.Errorf("LEDGER_BROKEN_CHAIN: non-monotonic sequence detected between #%d and #%d", prevBlock.SequenceID, b.SequenceID)
				}
				if b.PrevBlockHash != prevBlock.CurrentHash {
					return fmt.Errorf("LEDGER_BROKEN_CHAIN: block #%d prev_hash does not match block #%d current_hash", b.SequenceID, prevBlock.SequenceID)
				}
			}

			expectedHash := ComputeNextAttestedLedgerHash(b.PrevBlockHash, b.RunID, b.EventType, b.ArtifactSHA, b.AttestationPublicKey, b.AttestationSignature, b.BlockTimestamp)
			if b.CurrentHash != expectedHash {
				return fmt.Errorf("LEDGER_DATA_MUTATED: block #%d hash mismatch (expected %s, got %s)", b.SequenceID, expectedHash, b.CurrentHash)
			}

			prevBlock = b
		}

		if len(entries) < batchSize {
			break
		}
		fromSeq = entries[len(entries)-1].SequenceID + 1
	}

	return nil
}


func entriesToBlocks(entries []store.AuditLedgerEntry) []LedgerBlock {
	blocks := make([]LedgerBlock, len(entries))
	for i, e := range entries {
		runID := "system"
		if e.RunID != nil && *e.RunID != "" {
			runID = *e.RunID
		}

		blocks[i] = LedgerBlock{
			SequenceID:           e.SequenceID,
			RunID:                runID,
			EventType:            e.EventType,
			ArtifactSHA:          strings.TrimSpace(e.ArtifactSHA),
			PrevBlockHash:        e.PrevBlockHash,
			CurrentHash:          e.CurrentBlockHash,
			AttestationPublicKey: e.AttestationPublicKey,
			AttestationSignature: e.AttestationSignature,
			BlockTimestamp:       e.BlockTimestamp,
		}
	}
	return blocks
}

// verifyChainSlice verifies a slice of contiguous blocks.
// If isGenesisIncluded is true, the first block must point to GenesisHash.
func verifyChainSlice(blocks []LedgerBlock, isGenesisIncluded bool) error {
	if len(blocks) == 0 {
		return nil
	}

	for i := 0; i < len(blocks); i++ {
		b := blocks[i]
		if i == 0 {
			if isGenesisIncluded {
				if b.PrevBlockHash != GenesisHash {
					return fmt.Errorf("LEDGER_TAMPERED: genesis block prev_hash must be zeroed, got %s", b.PrevBlockHash)
				}
			}
		} else {
			if b.PrevBlockHash != blocks[i-1].CurrentHash {
				return fmt.Errorf("LEDGER_BROKEN_CHAIN: block #%d prev_hash does not match block #%d current_hash",
					b.SequenceID, blocks[i-1].SequenceID)
			}
		}

		expectedHash := ComputeNextAttestedLedgerHash(b.PrevBlockHash, b.RunID, b.EventType, b.ArtifactSHA, b.AttestationPublicKey, b.AttestationSignature, b.BlockTimestamp)
		if b.CurrentHash != expectedHash {
			return fmt.Errorf("LEDGER_DATA_MUTATED: block #%d hash mismatch (expected %s, got %s)",
				b.SequenceID, expectedHash, b.CurrentHash)
		}
	}

	return nil
}
