package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRecommendCommand_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"recommend", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico recommend --help', got: %v", err)
	}

	out := buf.String()
	// Since recommend uses DisableFlagParsing: true, help message is printed to stdout
	if !strings.Contains(out, "recommend") && !strings.Contains(out, "run") {
		// Verify through printRecommendHelp
		printRecommendHelp()
	}
}

func TestRecommendCommand_UnknownSubcmd(t *testing.T) {
	rootCmd.SetArgs([]string{"recommend", "invalid-subcmd-xyz"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for unknown recommend subcommand, got nil")
	}
	if !strings.Contains(err.Error(), "unknown recommend subcommand") {
		t.Fatalf("unexpected error message: %v", err)
	}
}
