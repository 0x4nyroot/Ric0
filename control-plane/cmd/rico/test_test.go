package main

import (
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/cli"
)

func TestTestCommand_Flags(t *testing.T) {
	if testCmd == nil || testRunCmd == nil {
		t.Fatal("test commands cannot be nil")
	}

	expectedFlags := []string{
		"plugin", "params", "timeout", "plugins-dir", "sdk-dir",
	}

	for _, flagName := range expectedFlags {
		if f := testRunCmd.Flags().Lookup(flagName); f == nil {
			t.Errorf("expected flag '--%s' to be registered on test run", flagName)
		}
	}
}

func TestTestRun_MissingPluginError(t *testing.T) {
	origPluginID := testPluginID
	defer func() { testPluginID = origPluginID }()

	testPluginID = ""
	err := testRunCmd.RunE(testRunCmd, []string{})
	if err == nil {
		t.Fatal("expected error when plugin ID is empty, got nil")
	}
	if !strings.Contains(err.Error(), "plugin identifier is required") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestTestRun_NonexistentPlugin(t *testing.T) {
	_, err := cli.RunPlugin(cli.PluginRunnerConfig{
		PluginID:       "nonexistent-plugin-xyz-999",
		PluginsRoot:    "plugins",
		SDKPath:        "plugins/sdk/python",
		ParamsJSON:     "{}",
		TimeoutSeconds: 5,
	})
	if err == nil {
		t.Fatal("expected error for nonexistent plugin, got nil")
	}
	if !strings.Contains(err.Error(), "not found under") {
		t.Errorf("expected 'not found under' error, got: %v", err)
	}
}


