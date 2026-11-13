package main

import (
	"bytes"
	"strings"
	"testing"
)

func resetMCPFlags() {
	rootCmd.SetArgs(nil)
	_ = rootCmd.Flags().Set("help", "false")
	_ = mcpCmd.Flags().Set("help", "false")
}

func TestMCPCommand_Help(t *testing.T) {
	defer resetMCPFlags()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"mcp", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico mcp --help', got: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "mcp") && !strings.Contains(out, "Protocol") {
		t.Fatalf("expected help output to mention MCP protocol, got: %s", out)
	}
}

func TestMCPCommand_Info(t *testing.T) {
	defer resetMCPFlags()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"mcp", "info"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico mcp info', got: %v", err)
	}
}

func TestMCPCommand_UnknownSubcommand(t *testing.T) {
	defer resetMCPFlags()
	rootCmd.SetArgs([]string{"mcp", "unknown_subcmd_xyz"})

	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for unknown mcp subcommand, got nil")
	}
	if !strings.Contains(err.Error(), "unknown mcp subcommand") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestMCPCommand_ClusterFlags(t *testing.T) {
	expectedFlags := []string{
		"stdio", "verbose", "transport", "http-addr", "mcp-token",
		"master-grpc", "mtls-ca", "mtls-cert", "mtls-key", "mtls-server-name",
	}
	for _, flagName := range expectedFlags {
		if f := mcpCmd.Flags().Lookup(flagName); f == nil {
			t.Errorf("expected flag '--%s' to be registered on mcp command", flagName)
		}
	}
}
