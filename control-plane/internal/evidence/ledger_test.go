package evidence

import (
	"testing"
	"time"
)

func TestLedger_ChainAndTamperDetection(t *testing.T) {
	t0 := time.Date(2026, 10, 9, 12, 0, 0, 123000, time.UTC)
	t1 := t0.Add(1 * time.Second)
	t2 := t1.Add(1 * time.Second)

	// Block 0: Genesis
	h0 := ComputeNextLedgerHash(GenesisHash, "system", "SYSTEM_INIT", "", t0)
	b0 := LedgerBlock{
		SequenceID:     1,
		RunID:          "system",
		EventType:      "SYSTEM_INIT",
		ArtifactSHA:    "",
		PrevBlockHash:  GenesisHash,
		CurrentHash:    h0,
		BlockTimestamp: t0,
	}

	// Block 1: Run Started
	h1 := ComputeNextLedgerHash(h0, "run-101", "RUN_STARTED", "", t1)
	b1 := LedgerBlock{
		SequenceID:     2,
		RunID:          "run-101",
		EventType:      "RUN_STARTED",
		ArtifactSHA:    "",
		PrevBlockHash:  h0,
		CurrentHash:    h1,
		BlockTimestamp: t1,
	}

	// Block 2: Evidence Recorded
	artifactSHA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	h2 := ComputeNextLedgerHash(h1, "run-101", "EVIDENCE_RECORDED", artifactSHA, t2)
	b2 := LedgerBlock{
		SequenceID:     3,
		RunID:          "run-101",
		EventType:      "EVIDENCE_RECORDED",
		ArtifactSHA:    artifactSHA,
		PrevBlockHash:  h1,
		CurrentHash:    h2,
		BlockTimestamp: t2,
	}

	chain := []LedgerBlock{b0, b1, b2}

	// 1. Verify valid chain passes
	if err := VerifyLedgerChain(chain); err != nil {
		t.Fatalf("valid chain failed verification: %v", err)
	}

	// 2. Tamper test: Modify data in block 1
	tamperedChain := append([]LedgerBlock(nil), chain...)
	tamperedChain[1].RunID = "malicious-injected-run"

	if err := VerifyLedgerChain(tamperedChain); err == nil {
		t.Fatalf("expected tamper detection to catch mutated run_id, but it passed!")
	}
}

// TestLedger_AttestationSealingAndTamperDetection verifies that ephemeral Ed25519 attestation
// metadata is sealed into the block hash and tampering with either public key or signature
// is caught by VerifyLedgerChain.
func TestLedger_AttestationSealingAndTamperDetection(t *testing.T) {
	t0 := time.Date(2026, 10, 19, 10, 0, 0, 500000, time.UTC)
	t1 := t0.Add(1 * time.Second)

	// Genesis
	h0 := ComputeNextLedgerHash(GenesisHash, "system", "SYSTEM_GENESIS", "", t0)
	b0 := LedgerBlock{
		SequenceID:     1,
		RunID:          "system",
		EventType:      "SYSTEM_GENESIS",
		PrevBlockHash:  GenesisHash,
		CurrentHash:    h0,
		BlockTimestamp: t0,
	}

	// Attested evidence block
	artifactSHA := "5ea86243a024105cddc1408af7bcc824eb43e5726ab57427184b3101de94e14f"
	attestPubKey := "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	attestSig := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000"

	h1Attested := ComputeNextAttestedLedgerHash(h0, "run-attest-01", "EVIDENCE_CAPTURED", artifactSHA, attestPubKey, attestSig, t1)
	h1Unattested := ComputeNextLedgerHash(h0, "run-attest-01", "EVIDENCE_CAPTURED", artifactSHA, t1)

	if h1Attested == h1Unattested {
		t.Fatalf("Attested block hash must strictly differ from unattested block hash")
	}

	b1 := LedgerBlock{
		SequenceID:           2,
		RunID:                "run-attest-01",
		EventType:            "EVIDENCE_CAPTURED",
		ArtifactSHA:          artifactSHA,
		PrevBlockHash:        h0,
		CurrentHash:          h1Attested,
		AttestationPublicKey: attestPubKey,
		AttestationSignature: attestSig,
		BlockTimestamp:       t1,
	}

	chain := []LedgerBlock{b0, b1}

	// 1. Valid attested chain passes verification
	if err := VerifyLedgerChain(chain); err != nil {
		t.Fatalf("Valid attested chain failed verification: %v", err)
	}

	// 2. Tampering with attestation signature must fail
	tamperedSigChain := append([]LedgerBlock(nil), chain...)
	tamperedSigChain[1].AttestationSignature = "corrupted_signature_data"
	if err := VerifyLedgerChain(tamperedSigChain); err == nil {
		t.Fatalf("Expected tamper detection on mutated attestation signature, got nil")
	}

	// 3. Tampering with attestation public key must fail
	tamperedKeyChain := append([]LedgerBlock(nil), chain...)
	tamperedKeyChain[1].AttestationPublicKey = "corrupted_public_key_data"
	if err := VerifyLedgerChain(tamperedKeyChain); err == nil {
		t.Fatalf("Expected tamper detection on mutated attestation public key, got nil")
	}
}

func TestLedger_FormatWORMReference(t *testing.T) {
	bucket := "rric00-evidence-vault"
	key := "runs/uuid-1/stdout.bin"
	expected := "s3://rric00-evidence-vault/runs/uuid-1/stdout.bin"

	ref := FormatWORMReference(bucket, key)
	if ref != expected {
		t.Fatalf("expected %s, got %s", expected, ref)
	}
}
