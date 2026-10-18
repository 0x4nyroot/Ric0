package main

import (
	"testing"
)

func TestDBCommand_HelpAndUnknown(t *testing.T) {
	// 1. Help should return nil
	if err := runDBCommand([]string{"help"}); err != nil {
		t.Fatalf("expected nil for db help, got %v", err)
	}

	// 2. Unknown subcommand should return error
	if err := runDBCommand([]string{"invalid"}); err == nil {
		t.Fatalf("expected error for invalid db subcommand, got nil")
	}
}
