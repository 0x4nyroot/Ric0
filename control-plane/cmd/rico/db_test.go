package main

import (
	"os"
	"strings"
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

func TestGetComposeFile_StandalonePortableFallback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("RICO_ROOT", t.TempDir())
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmpWD := t.TempDir()
	if err := os.Chdir(tmpWD); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	p, err := getComposeFile()
	if err != nil {
		t.Fatalf("expected portable fallback compose file outside repo, got err: %v", err)
	}
	raw, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(raw), "5099:5099") {
		t.Fatalf("expected valid 5099 docker-compose.yml at %s: err=%v", p, err)
	}
}
