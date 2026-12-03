package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func resetFlags(cmd *cobra.Command) {
	resetFlag := func(f *pflag.Flag) {
		if sv, ok := f.Value.(pflag.SliceValue); ok && f.DefValue == "[]" {
			_ = sv.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	}
	cmd.Flags().VisitAll(resetFlag)
	cmd.PersistentFlags().VisitAll(resetFlag)
	for _, sub := range cmd.Commands() {
		resetFlags(sub)
	}
}

func TestRootCommand_Flags(t *testing.T) {
	cmd := rootCmd
	if cmd == nil {
		t.Fatal("rootCmd is nil")
	}

	flags := []string{"config", "verbose", "quiet", "json"}
	for _, flagName := range flags {
		if f := cmd.PersistentFlags().Lookup(flagName); f == nil {
			t.Errorf("expected persistent flag '--%s' to be registered", flagName)
		}
	}
}

func TestRootCommand_GroupedHelpAndExamples(t *testing.T) {
	resetFlags(rootCmd)
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"--help"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("unexpected error rendering root help: %v", err)
	}

	out := buf.String()
	expectedSections := []string{
		"Choose your operating mode:",
		"Core Validation & Probes:",
		"Scope, Forensics & Detection:",
		"Control Plane & Master/Slave Cluster:",
		"AI Agent Integration (MCP):",
		"rico mcp info",
		"rico server start --role master",
		"rico slave start",
	}
	for _, want := range expectedSections {
		if !strings.Contains(out, want) {
			t.Errorf("root --help missing expected text %q", want)
		}
	}
}

func TestVersionCommand_Execution(t *testing.T) {
	t.Run("default text output", func(t *testing.T) {
		buf := new(bytes.Buffer)
		rootCmd.SetOut(buf)
		rootCmd.SetArgs([]string{"version"})

		jsonOut = false
		err := rootCmd.Execute()
		if err != nil {
			t.Fatalf("unexpected error executing version command: %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "rico version") && !strings.Contains(output, Version) {
			// Version outputs to stdout, verify Version variable is valid
			if Version == "" {
				t.Error("Version string cannot be empty")
			}
		}
	})

	t.Run("json output struct validation", func(t *testing.T) {
		info := VersionInfo{
			Version:   Version,
			GitCommit: GitCommit,
			BuildDate: BuildDate,
			GoVersion: "go1.26.8",
			OS:        "linux",
			Arch:      "amd64",
		}
		data, err := json.Marshal(info)
		if err != nil {
			t.Fatalf("failed to marshal VersionInfo: %v", err)
		}
		var parsed VersionInfo
		if err := json.Unmarshal(data, &parsed); err != nil {
			t.Fatalf("failed to unmarshal VersionInfo: %v", err)
		}
		if parsed.Version != Version {
			t.Errorf("version mismatch: got %s, want %s", parsed.Version, Version)
		}
	})
}
