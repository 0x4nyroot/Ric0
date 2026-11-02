package main

import (
	"path/filepath"
	"testing"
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
	root := findProjectRoot()
	manifestPath := filepath.Join(root, "plugins", "discovery", "t1082_system_info", "plugin.yaml")
	if err := runPluginCommand([]string{"validate", manifestPath}); err != nil {
		t.Fatalf("expected valid manifest for %s, got %v", manifestPath, err)
	}

	// 4. Unknown subcommand should return error
	if err := runPluginCommand([]string{"unknown"}); err == nil {
		t.Fatalf("expected error for unknown plugin subcommand, got nil")
	}
}

func TestPluginCommand_UnifiedCatalog350Count(t *testing.T) {
	root := findProjectRoot()
	pluginsDir := filepath.Join(root, "plugins")

	stats, err := GetUnifiedCatalogStats(pluginsDir)
	if err != nil {
		t.Fatalf("failed getting unified catalog stats: %v", err)
	}

	if stats.Total != 350 {
		t.Errorf("expected 350 total plugins in catalog, got %d", stats.Total)
	}

	if stats.Baseline != 19 {
		t.Errorf("expected 19 baseline plugins, got %d", stats.Baseline)
	}

	if stats.Phase14A != 25 {
		t.Errorf("expected 25 Phase 14A plugins, got %d", stats.Phase14A)
	}

	if stats.Phase14B != 25 {
		t.Errorf("expected 25 Phase 14B plugins, got %d", stats.Phase14B)
	}

	if stats.Phase16 != 81 {
		t.Errorf("expected 81 Phase 16 plugins, got %d", stats.Phase16)
	}

	if stats.Phase17 != 200 {
		t.Errorf("expected 200 Phase 17 plugins, got %d", stats.Phase17)
	}
}

func TestPluginCommand_UnifiedCatalog150Count(t *testing.T) {
	// Alias pointing to UnifiedCatalog350Count for backward compatibility
	TestPluginCommand_UnifiedCatalog350Count(t)
}

func TestPluginCommand_UnifiedCatalog69Count(t *testing.T) {
	// Alias pointing to UnifiedCatalog150Count for backward compatibility
	TestPluginCommand_UnifiedCatalog150Count(t)
}

func TestPluginCommand_ListSummary(t *testing.T) {
	if err := runPluginCommand([]string{"list", "--summary"}); err != nil {
		t.Fatalf("expected nil for plugin list --summary, got %v", err)
	}
}
