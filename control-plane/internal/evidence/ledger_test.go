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
