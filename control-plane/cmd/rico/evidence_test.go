package main

import (
	"bytes"
	"strings"
	"testing"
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

	// 4. Verify without args
	resetFlags(rootCmd)
	rootCmd.SetArgs([]string{"evidence", "verify"})
	err = rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for 'evidence verify' without args, got nil")
	}
	if !strings.Contains(err.Error(), "usage: rico evidence verify") {
		t.Fatalf("unexpected error message: %v", err)
	}
}
