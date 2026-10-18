package main

import (
	"testing"
)

func TestRunnerCommand_HelpAndStatus(t *testing.T) {
	// 1. Help should return nil
	if err := runRunnerCommand([]string{"help"}); err != nil {
		t.Fatalf("expected nil for runner help, got %v", err)
	}

	// 2. Status should return nil without active runner
	if err := runRunnerCommand([]string{"status"}); err != nil {
		t.Fatalf("expected nil for runner status, got %v", err)
	}

	// 3. Self-test should invoke runner binary and succeed
	if err := runRunnerCommand([]string{"test"}); err != nil {
		t.Fatalf("expected nil for runner test, got %v", err)
	}

	// 4. Invalid subcommand should return error
	if err := runRunnerCommand([]string{"nonexistent"}); err == nil {
		t.Fatalf("expected error for nonexistent subcommand, got nil")
	}
}
