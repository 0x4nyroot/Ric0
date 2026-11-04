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
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetArgs([]string{"detection", "ping"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected detection ping to succeed, got: %v", err)
	}
}

func TestDetectionCommand_CorrelateExecution(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetArgs([]string{"detection", "correlate", "--run-id", "00000000-0000-0000-0000-000000000001", "--technique", "T1003.001"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected detection correlate to succeed, got: %v", err)
	}
}
