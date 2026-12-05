package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindProjectRoot_SystemDataDir(t *testing.T) {
	t.Setenv("RICO_ROOT", "")
	t.Setenv("HOME", t.TempDir())
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	sysDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sysDir, "plugins"), 0755); err != nil {
		t.Fatalf("failed creating plugins dir: %v", err)
	}

	origSysDirs := systemDataDirs
	systemDataDirs = []string{sysDir}
	t.Cleanup(func() { systemDataDirs = origSysDirs })

	isolated := t.TempDir()
	if err := os.Chdir(isolated); err != nil {
		t.Fatalf("os.Chdir failed: %v", err)
	}

	if got := findProjectRoot(); got != sysDir {
		t.Fatalf("expected system data dir %q, got %q", sysDir, got)
	}
}

func TestRunnerCommand_HelpAndStatus(t *testing.T) {
	// 1. Help should return nil
	if err := runRunnerCommand([]string{"help"}); err != nil {
		t.Fatalf("expected nil for runner help, got %v", err)
	}

	// 2. Status should return nil without active runner
	if err := runRunnerCommand([]string{"status"}); err != nil {
		t.Fatalf("expected nil for runner status, got %v", err)
	}

	// 3. Self-test should invoke runner binary and succeed (building if missing)
	if err := runRunnerCommand([]string{"test"}); err != nil {
		if strings.Contains(err.Error(), "rico-runner binary not found") {
			root := findProjectRoot()
			cmd := exec.Command("make", "-C", filepath.Join(root, "runner"), "bin/rico-runner")
			if _, buildErr := cmd.CombinedOutput(); buildErr == nil {
				if errRetry := runRunnerCommand([]string{"test"}); errRetry != nil {
					t.Fatalf("expected nil for runner test after building runner, got %v", errRetry)
				}
			} else {
				t.Skipf("skipping runner self-test: binary not found and compile skipped: %v", buildErr)
			}
		} else {
			t.Fatalf("expected nil for runner test, got %v", err)
		}
	}

	// 4. Invalid subcommand should return error
	if err := runRunnerCommand([]string{"nonexistent"}); err == nil {
		t.Fatalf("expected error for nonexistent subcommand, got nil")
	}
}
