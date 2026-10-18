package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type LedgerBlock struct {
	SequenceID     uint64
	RunID          string
	EventType      string
	ArtifactSHA    string
	PrevBlockHash  string
	CurrentHash    string
	BlockTimestamp time.Time
}

// ComputeNextLedgerHash produces deterministic SHA-256 block hashes aligned with PostgreSQL TIMESTAMPTZ microsecond resolution.
func ComputeNextLedgerHash(prevHash string, runID string, eventType string, artifactSHA string, t time.Time) string {
	artifactSHA = strings.TrimSpace(artifactSHA)
	payload := fmt.Sprintf("%s|%s|%s|%s|%d", prevHash, runID, eventType, artifactSHA, t.UnixMicro())
	digest := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(digest[:])
}

// VerifyLedgerChain walks the block ledger and mathematically verifies tamper-free cryptographic hash continuity.
func VerifyLedgerChain(blocks []LedgerBlock) error {
	if len(blocks) == 0 {
		return nil
	}

	for i := 0; i < len(blocks); i++ {
		b := blocks[i]
		if i == 0 {
			if b.PrevBlockHash != GenesisHash {
				return fmt.Errorf("LEDGER_TAMPERED: genesis block prev_hash must be zeroed, got %s", b.PrevBlockHash)
			}
		} else {
			if b.PrevBlockHash != blocks[i-1].CurrentHash {
				return fmt.Errorf("LEDGER_BROKEN_CHAIN: block #%d prev_hash does not match block #%d current_hash",
					b.SequenceID, blocks[i-1].SequenceID)
			}
		}

		expectedHash := ComputeNextLedgerHash(b.PrevBlockHash, b.RunID, b.EventType, b.ArtifactSHA, b.BlockTimestamp)
		if b.CurrentHash != expectedHash {
			return fmt.Errorf("LEDGER_DATA_MUTATED: block #%d hash mismatch (expected %s, got %s)",
				b.SequenceID, expectedHash, b.CurrentHash)
		}
	}

	return nil
}
