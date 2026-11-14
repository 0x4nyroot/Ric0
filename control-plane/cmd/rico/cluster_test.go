package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterPKIAndOnboardDevMemory(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	scopeKey := filepath.Join(tmp, "keys", "master_scope.key")
	outBundle := filepath.Join(tmp, "tenant-acme")

	// 1. rico cluster pki init
	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"cluster", "pki", "init", "--out", caDir, "--org", "Acme Security"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("cluster pki init failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(caDir, "ca.crt")); err != nil {
		t.Fatalf("expected ca.crt to exist: %v", err)
	}

	// 2. rico cluster pki issue with real domain & IP SAN
	resetFlags(rootCmd)
	buf.Reset()
	rootCmd.SetArgs([]string{
		"cluster", "pki", "issue",
		"--ca-dir", caDir,
		"--role", "master",
		"--name", "master-prod",
		"--hosts", "master.acme.example,203.0.113.10",
		"--tenant", "acme",
		"--zone", "eu-central",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("cluster pki issue failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(caDir, "master-prod.crt")); err != nil {
		t.Fatalf("expected master-prod.crt to exist: %v", err)
	}

	// 3. rico cluster onboard --dev-memory
	resetFlags(rootCmd)
	buf.Reset()
	rootCmd.SetArgs([]string{
		"cluster", "onboard",
		"--dev-memory",
		"--org", "Acme Corp",
		"--workspace", "acme-prod",
		"--scope-name", "q4-validation",
		"--cidr", "10.90.0.0/24",
		"--zone", "dmz-acme",
		"--master-addr", "master.acme.example:9443",
		"--ca-dir", caDir,
		"--scope-key-file", scopeKey,
		"--out", outBundle,
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("cluster onboard failed: %v", err)
	}

	manifestRaw, err := os.ReadFile(filepath.Join(outBundle, "onboarding-manifest.json"))
	if err != nil {
		t.Fatalf("expected onboarding-manifest.json: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if manifest["db_port"] != float64(5099) {
		t.Fatalf("expected mandatory PG port 5099 in manifest, got %v", manifest["db_port"])
	}
	if pub, _ := manifest["scope_pubkey_hex"].(string); len(pub) != 64 {
		t.Fatalf("expected 64-char Ed25519 scope pubkey in manifest, got %q", pub)
	}
	slaveEnvRaw, err := os.ReadFile(filepath.Join(outBundle, "slave.env"))
	if err != nil {
		t.Fatalf("expected slave.env: %v", err)
	}
	if !strings.Contains(string(slaveEnvRaw), "RICO_MASTER_ADDR=master.acme.example:9443") {
		t.Fatalf("unexpected slave.env content: %s", string(slaveEnvRaw))
	}
}
