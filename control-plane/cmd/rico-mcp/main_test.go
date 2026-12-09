package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func TestFindProjectRoot_EnvOverride(t *testing.T) {
	expected := "/tmp/custom-rric00-root"
	t.Setenv("RICO_ROOT", expected)

	if got := findProjectRoot(); got != expected {
		t.Fatalf("expected findProjectRoot()=%q with RICO_ROOT set, got %q", expected, got)
	}
}

func TestFindProjectRoot_WalksUpToProjectMarker(t *testing.T) {
	t.Setenv("RICO_ROOT", "")
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "plugins"), 0755); err != nil {
		t.Fatalf("failed creating plugins dir fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "Makefile"), []byte("all:\n"), 0644); err != nil {
		t.Fatalf("failed creating Makefile fixture: %v", err)
	}
	nested := filepath.Join(root, "control-plane", "cmd", "rico-mcp")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatalf("failed creating nested dir: %v", err)
	}
	if err := os.Chdir(nested); err != nil {
		t.Fatalf("os.Chdir failed: %v", err)
	}

	if got := findProjectRoot(); got != root {
		t.Fatalf("expected walk-up root %q, got %q", root, got)
	}
}

func TestFindProjectRoot_SystemDataDirFallback(t *testing.T) {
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

func TestFindProjectRoot_FallbackWhenAbsent(t *testing.T) {
	t.Setenv("RICO_ROOT", "")
	t.Setenv("HOME", t.TempDir())
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	origSysDirs := systemDataDirs
	systemDataDirs = nil
	t.Cleanup(func() { systemDataDirs = origSysDirs })

	isolated := t.TempDir()
	if err := os.Chdir(isolated); err != nil {
		t.Fatalf("os.Chdir failed: %v", err)
	}

	if got := findProjectRoot(); got != "." {
		t.Fatalf("expected fallback '.' when project markers and system dirs are absent, got %q", got)
	}
}

func TestFlagsRegisteredWithExpectedDefaults(t *testing.T) {
	expectedDefaults := map[string]string{
		"version":          "false",
		"info":             "false",
		"root":             "",
		"transport":        "stdio",
		"http-addr":        "127.0.0.1:8090",
		"mcp-token":        "",
		"mcp-auth-file":    "",
		"master-grpc":      "",
		"mtls-ca":          "",
		"mtls-cert":        "",
		"mtls-key":         "",
		"mtls-server-name": "",
	}

	for name, wantDef := range expectedDefaults {
		f := flag.Lookup(name)
		if f == nil {
			t.Errorf("expected CLI flag -%s to be registered", name)
			continue
		}
		if f.DefValue != wantDef {
			t.Errorf("flag -%s default mismatch: got %q, want %q", name, f.DefValue, wantDef)
		}
	}
}
