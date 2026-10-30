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

func TestTestRun_E2E_T1082(t *testing.T) {
	res, err := cli.RunPlugin(cli.PluginRunnerConfig{
		PluginID:       "t1082",
		PluginsRoot:    "plugins",
		SDKPath:        "plugins/sdk/python",
		ParamsJSON:     "{}",
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("failed executing real T1082 plugin via CLI runner: %v", err)
	}

	if res.Status != "SUCCESS" {
		t.Errorf("expected SUCCESS status, got %s (message: %s)", res.Status, res.Message)
	}

	if !res.CleanupSuccess {
		t.Error("expected CleanupSuccess to be true")
	}

	if res.SystemResidueDetected {
		t.Error("expected SystemResidueDetected to be false (Zero-Residue Policy)")
	}

	if len(res.Evidence) == 0 {
		t.Error("expected at least 1 captured evidence artifact")
	}

	for _, ev := range res.Evidence {
		if len(ev.SHA256) != 64 {
			t.Errorf("artifact %s has invalid SHA-256 digest '%s'", ev.Identifier, ev.SHA256)
		}
	}
}

func TestTestRun_E2E_Phase14B_T1036_005(t *testing.T) {
	res, err := cli.RunPlugin(cli.PluginRunnerConfig{
		PluginID:       "t1036.005",
		PluginsRoot:    "plugins",
		SDKPath:        "plugins/sdk/python",
		ParamsJSON:     "{}",
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("failed executing real Phase 14B T1036.005 plugin via CLI runner: %v", err)
	}

	if res.Status != "SUCCESS" {
		t.Errorf("expected SUCCESS status, got %s (message: %s)", res.Status, res.Message)
	}

	if !res.CleanupSuccess {
		t.Error("expected CleanupSuccess to be true")
	}

	if res.SystemResidueDetected {
		t.Error("expected SystemResidueDetected to be false (Zero-Residue Policy)")
	}

	if len(res.Evidence) == 0 {
		t.Error("expected at least 1 captured evidence artifact")
	}

	for _, ev := range res.Evidence {
		if len(ev.SHA256) != 64 {
			t.Errorf("artifact %s has invalid SHA-256 digest '%s'", ev.Identifier, ev.SHA256)
		}
	}
}
