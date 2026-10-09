package store

import (
	"strings"
	"testing"
)

func TestBuildConnectionString_StrictPort5099(t *testing.T) {
	// GEMINI.md compliance test: Port 5432 must be rejected
	cfg5432 := Config{
		Host:     "127.0.0.1",
		Port:     5432,
		User:     "rico_user",
		Password: "secret_password",
		Database: "rico_db",
	}

	_, err := BuildConnectionString(cfg5432)
	if err == nil {
		t.Fatalf("expected error for standard port 5432 per GEMINI.md rule, but got nil")
	}

	// Port 5099 must be accepted
	cfg5099 := Config{
		Host:     "127.0.0.1",
		Port:     5099,
		User:     "rico_user",
		Password: "p@ssword!with#special:chars",
		Database: "rico_evidence_db",
	}

	connStr, err := BuildConnectionString(cfg5099)
	if err != nil {
		t.Fatalf("expected success for port 5099, got err: %v", err)
	}

	if !strings.Contains(connStr, ":5099/") {
		t.Errorf("connection string does not contain :5099/, got: %s", connStr)
	}
	if !strings.Contains(connStr, "sslmode=verify-full") {
		t.Errorf("connection string missing sslmode=verify-full, got: %s", connStr)
	}
}
