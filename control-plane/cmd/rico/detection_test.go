package main

import (
	"bytes"
	"testing"
)

func TestDetectionCommand_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetArgs([]string{"detection", "--help"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected detection --help to succeed, got: %v", err)
	}

	out := buf.String()
	if !bytes.Contains(buf.Bytes(), []byte("Correlate executed security validation runs")) {
		t.Errorf("expected detection description in help output, got: %s", out)
	}
}

func TestDetectionCommand_SubcommandsRegistered(t *testing.T) {
	subcommands := []string{"correlate", "list", "ping"}
	found := make(map[string]bool)

	for _, cmd := range detectionCmd.Commands() {
		found[cmd.Name()] = true
	}

	for _, sub := range subcommands {
		if !found[sub] {
			t.Errorf("expected detection subcommand '%s' to be registered", sub)
		}
	}
}

func TestDetectionCommand_PingExecution(t *testing.T) {
	t.Cleanup(func() { detectionSource = "" })
	for _, envKey := range []string{
		"RICO_DETECTION_PROVIDER",
		"RICO_WAZUH_URL",
		"RICO_CROWDSTRIKE_CLIENT_ID",
		"RICO_DEFENDER_TENANT_ID",
		"RICO_SPLUNK_URL",
	} {
		t.Setenv(envKey, "")
	}

	// Fail-closed: no provider configured and no --source flag should return an error.
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetArgs([]string{"detection", "ping"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatalf("expected fail-closed error when no detection provider is configured")
	}

	// Explicit --source simulated must succeed.
	rootCmd.SetArgs([]string{"detection", "ping", "--source", "simulated"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected detection ping --source simulated to succeed, got: %v", err)
	}
}

func TestDetectionCommand_CorrelateExecution(t *testing.T) {
	t.Cleanup(func() { detectionSource = "" })
	for _, envKey := range []string{
		"RICO_DETECTION_PROVIDER",
		"RICO_WAZUH_URL",
		"RICO_CROWDSTRIKE_CLIENT_ID",
		"RICO_DEFENDER_TENANT_ID",
		"RICO_SPLUNK_URL",
	} {
		t.Setenv(envKey, "")
	}

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)

	// Fail-closed without provider or --source.
	rootCmd.SetArgs([]string{"detection", "correlate", "--run-id", "00000000-0000-0000-0000-000000000001", "--technique", "T1003.001"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatalf("expected fail-closed error when no detection provider is configured")
	}

	// Env var RICO_DETECTION_PROVIDER=simulated succeeds without --source flag.
	detectionSource = ""
	t.Setenv("RICO_DETECTION_PROVIDER", "simulated")
	rootCmd.SetArgs([]string{"detection", "correlate", "--run-id", "00000000-0000-0000-0000-000000000001", "--technique", "T1003.001"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected detection correlate with RICO_DETECTION_PROVIDER=simulated to succeed, got: %v", err)
	}
}
