package main

import (
	"strings"
	"testing"
)

func TestServerCommand_Flags(t *testing.T) {
	if serverCmd == nil || serverStartCmd == nil {
		t.Fatal("server commands cannot be nil")
	}

	expectedFlags := []string{
		"db-host", "db-port", "db-name", "db-user", "db-pass",
		"db-sslmode", "migrate", "migrations-path", "http-addr",
		"wire-addr", "plugins-path", "dev",
	}

	for _, flagName := range expectedFlags {
		if f := serverStartCmd.Flags().Lookup(flagName); f == nil {
			t.Errorf("expected flag '--%s' to be registered on server start", flagName)
		}
	}
}

func TestServerStart_PortPolicyEnforcement(t *testing.T) {
	// Backup original flag values
	origPort := serverDBPort
	defer func() { serverDBPort = origPort }()

	// Explicit violation: Standard port 5432 is strictly forbidden per GEMINI.md
	serverDBPort = 5432
	serverDBHost = "127.0.0.1"

	err := runServerStart()
	if err == nil {
		t.Fatal("expected failure on non-5099 database port, got nil")
	}

	if !strings.Contains(err.Error(), "PostgreSQL port must strictly be 5099") {
		t.Errorf("expected GEMINI.md port policy error, got: %v", err)
	}
}
