package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

func TestEvidenceCommand_HelpAndUnknown(t *testing.T) {
	resetFlags(rootCmd)
	// 1. Help output
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"evidence", "help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico evidence help', got: %v", err)
	}

	// 2. Unknown subcommand
	resetFlags(rootCmd)
	rootCmd.SetArgs([]string{"evidence", "nonexistent"})
	err = rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for unknown evidence subcommand, got nil")
	}
	if !strings.Contains(err.Error(), "unknown evidence subcommand") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 3. Get without args
	resetFlags(rootCmd)
	rootCmd.SetArgs([]string{"evidence", "get"})
	err = rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for 'evidence get' without args, got nil")
	}
	if !strings.Contains(err.Error(), "usage: rico evidence get") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 5. Export without args
	resetFlags(rootCmd)
	rootCmd.SetArgs([]string{"evidence", "export"})
	err = rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for 'evidence export' without args, got nil")
	}
	if !strings.Contains(err.Error(), "run ID is required") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 6. Verify-proof without args
	resetFlags(rootCmd)
	rootCmd.SetArgs([]string{"evidence", "verify-proof"})
	err = rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for 'evidence verify-proof' without args, got nil")
	}
	if !strings.Contains(err.Error(), "proof file path is required") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestEvidenceCommand_VerifyProof_E2E(t *testing.T) {
	resetFlags(rootCmd)
	_, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed generating master key: %v", err)
	}

	artifacts := []store.EvidenceArtifact{
		{ID: "art-1", RunID: "run-e2e-proof", ArtifactType: "log", SHA256Digest: "1111111111111111111111111111111111111111111111111111111111111111"},
		{ID: "art-2", RunID: "run-e2e-proof", ArtifactType: "pcap", SHA256Digest: "2222222222222222222222222222222222222222222222222222222222222222"},
	}

	dossier, err := evidence.GenerateEvidenceDossier("run-e2e-proof", "camp-1", artifacts, priv)
	if err != nil {
		t.Fatalf("failed generating dossier: %v", err)
	}

	dossierBytes, _ := json.Marshal(dossier)
	tmpFile, err := os.CreateTemp("", "dossier_*.json")
	if err != nil {
		t.Fatalf("failed creating temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	_, _ = tmpFile.Write(dossierBytes)
	_ = tmpFile.Close()

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"evidence", "verify-proof", tmpFile.Name()})

	err = rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected verify-proof to succeed on valid dossier, got error: %v", err)
	}
}
