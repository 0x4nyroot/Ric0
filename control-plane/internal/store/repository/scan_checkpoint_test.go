package repository_test

import (
	"context"
	"errors"
	"testing"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func TestScanCheckpointRepository_ValidationAndMemoryContract(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryRepositories()
	if mem.ScanCheckpoints == nil {
		t.Fatal("expected ScanCheckpoints repository on MemoryRepositories")
	}

	// Port 5432 is strictly prohibited.
	err := mem.ScanCheckpoints.Upsert(ctx, &store.ScanCheckpointRecord{
		ScanID:     "scan-5432",
		TargetHost: "127.0.0.1",
		TargetPort: 5432,
	})
	if !errors.Is(err, store.ErrValidation) {
		t.Fatalf("expected ErrValidation for port 5432, got %v", err)
	}

	rec := &store.ScanCheckpointRecord{
		ScanID:          "scan-pg-001",
		TargetHost:      "127.0.0.1",
		TargetPort:      8080,
		UseTLS:          false,
		ScanProfile:     "full_exploit",
		ShardIndex:      0,
		ShardTotal:      2,
		CompletedPhases: []byte(`{"surface":true,"waf":true}`),
		SurfaceJSON:     []byte(`{"endpoints":{}}`),
		FindingsJSON:    []byte(`[{"id":"sqli-1"}]`),
	}
	if err := mem.ScanCheckpoints.Upsert(ctx, rec); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}

	got, err := mem.ScanCheckpoints.GetByScanID(ctx, "scan-pg-001")
	if err != nil {
		t.Fatalf("GetByScanID failed: %v", err)
	}
	if got.TargetPort != 8080 || string(got.CompletedPhases) != `{"surface":true,"waf":true}` {
		t.Fatalf("unexpected checkpoint record: %+v", got)
	}

	list, err := mem.ScanCheckpoints.ListRecent(ctx, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 recent checkpoint, got len=%d err=%v", len(list), err)
	}

	if err := mem.ScanCheckpoints.Delete(ctx, "scan-pg-001"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := mem.ScanCheckpoints.GetByScanID(ctx, "scan-pg-001"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Ensure pgScanCheckpointRepo enforces validation before hitting DBTX.
	pgRepo := repository.NewScanCheckpointRepository(nil)
	if err := pgRepo.Upsert(ctx, &store.ScanCheckpointRecord{ScanID: "s1", TargetHost: "127.0.0.1", TargetPort: 5432}); !errors.Is(err, store.ErrValidation) {
		t.Fatalf("expected pgRepo ErrValidation for port 5432, got %v", err)
	}
}
