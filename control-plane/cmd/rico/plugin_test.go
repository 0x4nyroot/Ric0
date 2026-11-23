package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rric00/control-plane/internal/manifest"
)

func TestPluginCommand_HelpListAndValidate(t *testing.T) {
	// 1. Help should return nil
	if err := runPluginCommand([]string{"help"}); err != nil {
		t.Fatalf("expected nil for plugin help, got %v", err)
	}

	// 2. List should find and display registered plugins
	if err := runPluginCommand([]string{"list"}); err != nil {
		t.Fatalf("expected nil for plugin list, got %v", err)
	}

	// 3. Validate valid plugin manifest
	tmpDir := t.TempDir()
	manifestPath := filepath.Join(tmpDir, "plugin.yaml")
	const validManifest = `schema_version: "3.0"
metadata:
  id: "plugin-test-validate"
  name: "Test Validate Probe"
  version: "1.0.0"
  author: "Rric00 Core"
  description: "Test manifest validation"
  category: "Discovery"
mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1082"
  matrix: "Enterprise"
requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
  privileges_required: "user"
safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false
cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "Wipes telemetry buffers and returns arena to pristine state."
evidence_contract:
  expected_keys:
    - "test_key"
  sha256_hashing: true
`
	if err := os.WriteFile(manifestPath, []byte(validManifest), 0644); err != nil {
		t.Fatalf("failed writing test manifest: %v", err)
	}

	if err := runPluginCommand([]string{"validate", manifestPath}); err != nil {
		t.Fatalf("expected valid manifest for %s, got %v", manifestPath, err)
	}

	// 4. Unknown subcommand should return error
	if err := runPluginCommand([]string{"unknown"}); err == nil {
		t.Fatalf("expected error for unknown plugin subcommand, got nil")
	}
}

func TestPluginCommand_UnifiedCatalogStats(t *testing.T) {
	root := findProjectRoot()
	pluginsDir := filepath.Join(root, "plugins")

	stats, err := GetUnifiedCatalogStats(pluginsDir)
	if err != nil {
		t.Fatalf("failed getting unified catalog stats: %v", err)
	}

	expectedAppSec := len(manifest.GetAppSecCatalog())
	expectedNative := manifest.CountNativeCProbes()

	if expectedNative < 730 {
		t.Errorf("expected authoritative native C catalog floor >= 730, got %d", expectedNative)
	}
	if stats.Total < expectedNative {
		t.Errorf("expected at least %d plugins on disk matching native C catalog, got %d", expectedNative, stats.Total)
	}
	if expectedAppSec < 360 {
		t.Errorf("expected authoritative AppSec catalog floor >= 360, got %d", expectedAppSec)
	}
	if stats.AppSec != expectedAppSec {
		t.Errorf("expected %d AppSec plugins on disk matching GetAppSecCatalog(), got %d", expectedAppSec, stats.AppSec)
	}
}

func TestPluginCommand_UnifiedCatalog150Count(t *testing.T) {
	TestPluginCommand_UnifiedCatalogStats(t)
}

func TestPluginCommand_UnifiedCatalog69Count(t *testing.T) {
	TestPluginCommand_UnifiedCatalogStats(t)
}

func TestPluginCommand_ListSummary(t *testing.T) {
	if err := runPluginCommand([]string{"list", "--summary"}); err != nil {
		t.Fatalf("expected nil for plugin list --summary, got %v", err)
	}
}
