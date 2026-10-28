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
	SequenceID           uint64
	RunID                string
	EventType            string
	ArtifactSHA          string
	PrevBlockHash        string
	CurrentHash          string
	AttestationPublicKey string
	AttestationSignature string
	BlockTimestamp       time.Time
}

// ComputeNextAttestedLedgerHash produces deterministic SHA-256 block hashes aligned with PostgreSQL TIMESTAMPTZ microsecond resolution,
// cryptographically sealing the ephemeral Ed25519 attestation public key and signature into the WORM chain.
func ComputeNextAttestedLedgerHash(prevHash string, runID string, eventType string, artifactSHA string, attestPubKey string, attestSig string, t time.Time) string {
	artifactSHA = strings.TrimSpace(artifactSHA)
	attestPubKey = strings.TrimSpace(attestPubKey)
	attestSig = strings.TrimSpace(attestSig)
	var payload string
	if attestPubKey != "" || attestSig != "" {
		payload = fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d", prevHash, runID, eventType, artifactSHA, attestPubKey, attestSig, t.UnixMicro())
	} else {
		payload = fmt.Sprintf("%s|%s|%s|%s|%d", prevHash, runID, eventType, artifactSHA, t.UnixMicro())
	}
	digest := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(digest[:])
}

// ComputeNextLedgerHash produces deterministic SHA-256 block hashes aligned with PostgreSQL TIMESTAMPTZ microsecond resolution without attestation metadata.
func ComputeNextLedgerHash(prevHash string, runID string, eventType string, artifactSHA string, t time.Time) string {
	return ComputeNextAttestedLedgerHash(prevHash, runID, eventType, artifactSHA, "", "", t)
}

// FormatWORMReference returns canonical s3:// URI representation for decoupled WORM evidence objects.
func FormatWORMReference(bucket, key string) string {
	return fmt.Sprintf("s3://%s/%s", bucket, key)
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

		expectedHash := ComputeNextAttestedLedgerHash(b.PrevBlockHash, b.RunID, b.EventType, b.ArtifactSHA, b.AttestationPublicKey, b.AttestationSignature, b.BlockTimestamp)
		if b.CurrentHash != expectedHash {
			return fmt.Errorf("LEDGER_DATA_MUTATED: block #%d hash mismatch (expected %s, got %s)",
				b.SequenceID, expectedHash, b.CurrentHash)
		}
	}

	return nil
}
