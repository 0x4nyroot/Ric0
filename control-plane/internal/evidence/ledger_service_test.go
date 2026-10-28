package evidence

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
)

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

func TestLedgerService_EnsureGenesis(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	// 1. Initial call creates genesis
	genesis1, err := svc.EnsureGenesis(ctx)
	if err != nil {
		t.Fatalf("expected successful EnsureGenesis, got %v", err)
	}
	if genesis1.SequenceID != 1 {
		t.Errorf("expected sequence 1, got %d", genesis1.SequenceID)
	}
	if genesis1.EventType != "SYSTEM_GENESIS" {
		t.Errorf("expected SYSTEM_GENESIS, got %s", genesis1.EventType)
	}
	if genesis1.PrevBlockHash != GenesisHash {
		t.Errorf("expected PrevBlockHash == GenesisHash, got %s", genesis1.PrevBlockHash)
	}

	// 2. Second call returns existing genesis
	genesis2, err := svc.EnsureGenesis(ctx)
	if err != nil {
		t.Fatalf("expected second EnsureGenesis to succeed, got %v", err)
	}
	if genesis2.SequenceID != genesis1.SequenceID {
		t.Errorf("expected same genesis block sequence, got %d vs %d", genesis1.SequenceID, genesis2.SequenceID)
	}
	if genesis2.CurrentBlockHash != genesis1.CurrentBlockHash {
		t.Errorf("expected same hash, got %s vs %s", genesis1.CurrentBlockHash, genesis2.CurrentBlockHash)
	}
}

func TestLedgerService_RecordEvent_Success(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	payload := "discovery probe launched"

	// Record event 1 (automatically creates genesis as block #1, event becomes block #2)
	b1, err := svc.RecordEvent(ctx, runID, "TASK_DISPATCHED", "", nil)
	if err != nil {
		t.Fatalf("expected successful RecordEvent 1, got %v", err)
	}
	if b1.SequenceID != 2 {
		t.Errorf("expected sequence 2 for first recorded event, got %d", b1.SequenceID)
	}

	// Record event 2
	b2, err := svc.RecordEvent(ctx, runID, "EVIDENCE_COLLECTED", sha, &payload)
	if err != nil {
		t.Fatalf("expected successful RecordEvent 2, got %v", err)
	}
	if b2.SequenceID != 3 {
		t.Errorf("expected sequence 3, got %d", b2.SequenceID)
	}
	if b2.PrevBlockHash != b1.CurrentBlockHash {
		t.Errorf("chain continuity broken: b2.Prev != b1.Current")
	}

	// Inline verify passes
	if err := svc.InlineVerify(ctx, 10); err != nil {
		t.Fatalf("expected inline verification to pass, got %v", err)
	}
}

func TestLedgerService_RecordEvent_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	// Empty event type
	_, err := svc.RecordEvent(ctx, "", "", "", nil)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for empty event type, got %v", err)
	}

	// Invalid run UUID
	_, err = svc.RecordEvent(ctx, "invalid-uuid", "TASK_RUN", "", nil)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for invalid run UUID, got %v", err)
	}
}

func TestLedgerService_VerifyFullChain_Success(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	// Empty chain should pass
	if err := svc.VerifyFullChain(ctx, 10); err != nil {
		t.Fatalf("expected empty chain to verify without error, got %v", err)
	}

	// Add 30 events
	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	for i := 1; i <= 30; i++ {
		eventType := fmt.Sprintf("EVENT_%d", i)
		_, err := svc.RecordEvent(ctx, runID, eventType, "", nil)
		if err != nil {
			t.Fatalf("failed to record event %d: %v", i, err)
		}
	}

	// Verify with small batch size to test batch pagination
	if err := svc.VerifyFullChain(ctx, 7); err != nil {
		t.Fatalf("expected VerifyFullChain to pass for valid 31 blocks, got %v", err)
	}
}

func TestLedgerService_VerifyFullChain_TamperDetection_DataMutated(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	for i := 1; i <= 10; i++ {
		_, err := svc.RecordEvent(ctx, runID, fmt.Sprintf("EVENT_%d", i), "", nil)
		if err != nil {
			t.Fatalf("failed to record event %d: %v", i, err)
		}
	}

	// Tamper block 5 in storage
	repo.mu.Lock()
	repo.blocks[4].EventType = "TAMPERED_EVENT"
	repo.mu.Unlock()

	err := svc.VerifyFullChain(ctx, 5)
	if err == nil {
		t.Fatalf("expected tamper detection to catch mutated event_type in block #5")
	}
	if !errors.Is(err, nil) && err.Error() == "" {
		t.Errorf("expected descriptive tamper error")
	}
}

func TestLedgerService_VerifyFullChain_TamperDetection_BrokenChain(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	for i := 1; i <= 5; i++ {
		_, err := svc.RecordEvent(ctx, runID, fmt.Sprintf("EVENT_%d", i), "", nil)
		if err != nil {
			t.Fatalf("failed to record event %d: %v", i, err)
		}
	}

	// Break chain connection on block 3
	repo.mu.Lock()
	repo.blocks[2].PrevBlockHash = "0000000000000000000000000000000000000000000000000000000000000000"
	repo.mu.Unlock()

	err := svc.VerifyFullChain(ctx, 10)
	if err == nil {
		t.Fatalf("expected broken chain error on mutated prev_block_hash")
	}
}

func TestLedgerService_ConcurrentRecordAndVerify(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	var wg sync.WaitGroup
	workers := 20

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			_, err := svc.RecordEvent(ctx, runID, fmt.Sprintf("CONCURRENT_EVENT_%d", workerID), "", nil)
			if err != nil {
				t.Errorf("worker %d failed to record event: %v", workerID, err)
			}
		}(i)
	}

	wg.Wait()

	// 1 genesis + 20 concurrent events = 21 blocks
	count, err := repo.CountBlocks(ctx)
	if err != nil {
		t.Fatalf("failed to count blocks: %v", err)
	}
	if count != int64(workers+1) {
		t.Errorf("expected %d blocks, got %d", workers+1, count)
	}

	// Verify entire chain integrity
	if err := svc.VerifyFullChain(ctx, 5); err != nil {
		t.Fatalf("VerifyFullChain failed after concurrent writes: %v", err)
	}
}

func TestLedgerService_RecordWORMEvent_DecoupledPayload(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	sha := "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f"
	bucket := "rric00-evidence-vault"
	objectKey := "runs/a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11/stdout_1001.bin"
	attestPub := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	attestSig := "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"

	entry, err := svc.RecordWORMEvent(ctx, runID, "EVIDENCE_CAPTURED", sha, bucket, objectKey, attestPub, attestSig)
	if err != nil {
		t.Fatalf("expected successful RecordWORMEvent, got %v", err)
	}

	if entry.PayloadData == nil || *entry.PayloadData != "s3://rric00-evidence-vault/runs/a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11/stdout_1001.bin" {
		t.Fatalf("unexpected PayloadData in WORM ledger entry: %v", entry.PayloadData)
	}

	if entry.ArtifactSHA != sha {
		t.Fatalf("expected ArtifactSHA %s, got %s", sha, entry.ArtifactSHA)
	}

	if err := svc.VerifyFullChain(ctx, 10); err != nil {
		t.Fatalf("VerifyFullChain failed for WORM event: %v", err)
	}
}

func TestLedgerService_HugePayloadDecouplingSanitization(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAuditLedgerRepo()
	svc := NewLedgerService(repo)

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	sha := "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f"

	// 5 MB dummy payload simulating accidental raw BLOB leak into PostgreSQL ledger
	hugePayload := make([]byte, 5*1024*1024)
	for i := range hugePayload {
		hugePayload[i] = 'A'
	}
	hugeStr := string(hugePayload)

	entry, err := svc.RecordAttestedEvent(ctx, runID, "EVIDENCE_CAPTURED", sha, &hugeStr, "", "")
	if err != nil {
		t.Fatalf("RecordAttestedEvent failed: %v", err)
	}

	if entry.PayloadData == nil {
		t.Fatal("expected sanitized payload data pointer")
	}

	// Must be sanitized to compact digest reference, preventing WAL/TOAST bloat
	if len(*entry.PayloadData) > 256 {
		t.Fatalf("payload data was not decoupled! length=%d", len(*entry.PayloadData))
	}

	if err := svc.VerifyFullChain(ctx, 10); err != nil {
		t.Fatalf("VerifyFullChain failed after huge payload sanitization: %v", err)
	}
}

