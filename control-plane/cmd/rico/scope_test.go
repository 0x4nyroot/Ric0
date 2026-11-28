package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestScopeCommand_Help(t *testing.T) {
	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scope", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico scope --help', got: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "list-revocations") {
		t.Errorf("expected output to contain 'list-revocations', got: %s", out)
	}
	if !strings.Contains(out, "create") || !strings.Contains(out, "sync-key") {
		t.Errorf("expected output to contain 'create' and 'sync-key', got: %s", out)
	}
	if !strings.Contains(out, "revoke") {
		t.Errorf("expected output to contain 'revoke', got: %s", out)
	}
}

func TestScopeCreateAndSyncKey_Help(t *testing.T) {
	for _, sub := range [][]string{{"scope", "create", "--help"}, {"scope", "list", "--help"}, {"scope", "sync-key", "--help"}} {
		resetFlags(rootCmd)
		buf := new(bytes.Buffer)
		rootCmd.SetOut(buf)
		rootCmd.SetErr(buf)
		rootCmd.SetArgs(sub)
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("expected nil error for %v, got: %v", sub, err)
		}
	}
}

func TestScopeRevokeCommand_MissingTaskID(t *testing.T) {
	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scope", "revoke"})

	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for 'rico scope revoke' without --task-id, got nil")
	}
	if !strings.Contains(err.Error(), "required flag(s) \"task-id\" not set") &&
		!strings.Contains(err.Error(), "task-id is required") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestScopeRevokeCommand_Help(t *testing.T) {
	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scope", "revoke", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico scope revoke --help', got: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "--task-id") {
		t.Errorf("expected help to describe --task-id, got: %s", out)
	}
	if !strings.Contains(out, "--reason") {
		t.Errorf("expected help to describe --reason, got: %s", out)
	}
}

func TestScopeListRevocationsCommand_Help(t *testing.T) {
	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scope", "list-revocations", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico scope list-revocations --help', got: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "--limit") {
		t.Errorf("expected help to describe --limit, got: %s", out)
	}
}
