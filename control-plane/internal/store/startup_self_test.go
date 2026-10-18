package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/store"
)

// TestStartupSelfTest_MigratorValidation verifies fail-closed validation on nil pools.
func TestStartupSelfTest_MigratorValidation(t *testing.T) {
	m := store.NewMigrator(nil, "deployments/migrations")

	t.Run("nil pool Up() error", func(t *testing.T) {
		_, err := m.Up()
		if err == nil {
			t.Fatal("expected error when running migrations on nil pool, got nil")
		}
		if !strings.Contains(err.Error(), "connection pool cannot be nil") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("nil pool Down() error", func(t *testing.T) {
		err := m.Down(1)
		if err == nil {
			t.Fatal("expected error when rolling back migrations on nil pool, got nil")
		}
	})

	t.Run("nil pool Version() error", func(t *testing.T) {
		_, _, err := m.Version()
		if err == nil {
			t.Fatal("expected error when checking migration version on nil pool, got nil")
		}
	})
}

// TestStartupSelfTest_GenesisVerification tests ledger genesis block initialization invariants.
func TestStartupSelfTest_GenesisVerification(t *testing.T) {

	// Invariant: ComputeNextLedgerHash with GenesisHash must produce 64-hex deterministic string
	now := time.Now().Truncate(time.Microsecond)
	hash := evidence.ComputeNextLedgerHash(evidence.GenesisHash, "system", "SYSTEM_GENESIS", "", now)
	if len(hash) != 64 {
		t.Fatalf("expected 64-character hex hash, got %d chars: %s", len(hash), hash)
	}

	// Invariant: Blank/spaced artifactSHA must produce identical hash due to TrimSpace hardening
	hashPadded := evidence.ComputeNextLedgerHash(evidence.GenesisHash, "system", "SYSTEM_GENESIS", "   ", now)
	if hash != hashPadded {
		t.Fatalf("expected identical hash for padded artifact_sha, got %s vs %s", hash, hashPadded)
	}
}
