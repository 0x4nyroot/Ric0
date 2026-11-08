package evidence_test

import (
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
)

// TestEvidence_GenesisVerification tests ledger genesis block initialization invariants.
func TestEvidence_GenesisVerification(t *testing.T) {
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
