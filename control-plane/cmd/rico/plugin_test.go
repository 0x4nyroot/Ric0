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
