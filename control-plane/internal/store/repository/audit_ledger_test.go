package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestAuditLedgerRepo_AppendBlock_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	mockDB := &mockDB{}
	repo := repository.NewAuditLedgerRepository(mockDB)

	validHex64 := "0000000000000000000000000000000000000000000000000000000000000000"
	validHex64_2 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// 1. Nil entry
	_, err := repo.AppendBlock(ctx, nil)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for nil entry, got %v", err)
	}

	// 2. Empty event_type
	entry := &store.AuditLedgerEntry{
		PrevBlockHash:    validHex64,
		CurrentBlockHash: validHex64_2,
	}
	_, err = repo.AppendBlock(ctx, entry)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for empty event_type, got %v", err)
	}

	// 3. Invalid prev_block_hash
	entry.EventType = "SYSTEM_GENESIS"
	entry.PrevBlockHash = "invalid_hash"
	_, err = repo.AppendBlock(ctx, entry)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for invalid prev_block_hash, got %v", err)
	}

	// 4. Invalid current_block_hash
	entry.PrevBlockHash = validHex64
	entry.CurrentBlockHash = "short_hash"
	_, err = repo.AppendBlock(ctx, entry)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for invalid current_block_hash, got %v", err)
	}

	// 5. Invalid artifact_sha
	entry.CurrentBlockHash = validHex64_2
	entry.ArtifactSHA = "bad_sha"
	_, err = repo.AppendBlock(ctx, entry)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for invalid artifact_sha, got %v", err)
	}

	// 6. Invalid run UUID
	entry.ArtifactSHA = validHex64
	badUUID := "not-a-uuid"
	entry.RunID = &badUUID
	_, err = repo.AppendBlock(ctx, entry)
	if !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for invalid run UUID, got %v", err)
	}
}

func TestAuditLedgerRepo_AppendBlock_Success(t *testing.T) {
	ctx := context.Background()
	validHex64 := "0000000000000000000000000000000000000000000000000000000000000000"
	validHex64_2 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	now := time.Now().Truncate(time.Microsecond)

	mockDB := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFn: func(dest ...any) error {
					*dest[0].(*uint64) = 42
					*dest[1].(*time.Time) = now
					return nil
				},
			}
		},
	}

	repo := repository.NewAuditLedgerRepository(mockDB)
	entry := &store.AuditLedgerEntry{
		EventType:        "TEST_EVENT",
		PrevBlockHash:    validHex64,
		CurrentBlockHash: validHex64_2,
		BlockTimestamp:   now,
	}

	seqID, err := repo.AppendBlock(ctx, entry)
	if err != nil {
		t.Fatalf("expected successful AppendBlock, got %v", err)
	}

	if seqID != 42 {
		t.Errorf("expected seqID 42, got %d", seqID)
	}
	if entry.SequenceID != 42 {
		t.Errorf("expected entry.SequenceID 42, got %d", entry.SequenceID)
	}
	if !entry.BlockTimestamp.Equal(now) {
		t.Errorf("expected timestamp %v, got %v", now, entry.BlockTimestamp)
	}
}

func TestAuditLedgerRepo_ReadChain(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)
	validHex64 := "0000000000000000000000000000000000000000000000000000000000000000"
	validHex64_2 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	runID := "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
	payload := "test payload"

	mockDB := &mockDB{
		queryFn: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
			data := [][]any{
				{uint64(1), nil, "SYSTEM_GENESIS", validHex64, validHex64_2, "", nil, "", "", now},
				{uint64(2), runID, "EVENT_1", validHex64_2, validHex64, validHex64, payload, "", "", now},
			}
			return newMockRows(data), nil
		},
	}

	repo := repository.NewAuditLedgerRepository(mockDB)
	entries, err := repo.ReadChain(ctx, 1, 10)
	if err != nil {
		t.Fatalf("expected successful ReadChain, got %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].SequenceID != 1 || entries[1].SequenceID != 2 {
		t.Errorf("unexpected sequence IDs in chain")
	}
	if entries[1].RunID == nil || *entries[1].RunID != runID {
		t.Errorf("expected runID %s in block 2", runID)
	}
}

func TestAuditLedgerRepo_GetLatestBlock(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)
	validHex64 := "0000000000000000000000000000000000000000000000000000000000000000"

	// 1. Found latest
	mockFound := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFn: func(dest ...any) error {
					*dest[0].(*uint64) = 99
					*dest[1].(**string) = nil
					*dest[2].(*string) = "SYSTEM_GENESIS"
					*dest[3].(*string) = validHex64
					*dest[4].(*string) = validHex64
					*dest[5].(*string) = ""
					*dest[6].(**string) = nil
					*dest[7].(*string) = ""
					*dest[8].(*string) = ""
					*dest[9].(*time.Time) = now
					return nil
				},
			}
		},
	}

	repo := repository.NewAuditLedgerRepository(mockFound)
	latest, err := repo.GetLatestBlock(ctx)
	if err != nil {
		t.Fatalf("expected successful GetLatestBlock, got %v", err)
	}
	if latest.SequenceID != 99 {
		t.Errorf("expected seqID 99, got %d", latest.SequenceID)
	}

	// 2. Not found
	mockNotFound := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFn: func(dest ...any) error {
					return pgx.ErrNoRows
				},
			}
		},
	}
	repoNotFound := repository.NewAuditLedgerRepository(mockNotFound)
	_, err = repoNotFound.GetLatestBlock(ctx)
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestAuditLedgerRepo_CountBlocks(t *testing.T) {
	ctx := context.Background()
	mockDB := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFn: func(dest ...any) error {
					*dest[0].(*int64) = 150
					return nil
				},
			}
		},
	}

	repo := repository.NewAuditLedgerRepository(mockDB)
	count, err := repo.CountBlocks(ctx)
	if err != nil {
		t.Fatalf("expected successful CountBlocks, got %v", err)
	}
	if count != 150 {
		t.Errorf("expected count 150, got %d", count)
	}
}
