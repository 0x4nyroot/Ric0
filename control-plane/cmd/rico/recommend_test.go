package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/webprobe"
)

func resetRootCmd() {
	rootCmd.SetArgs(nil)
	rootCmd.Flags().Set("help", "false")
	recommendCmd.Flags().Set("help", "false")
}

func TestRecommendCommand_Help(t *testing.T) {
	defer resetRootCmd()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"recommend", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico recommend --help', got: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "recommend") && !strings.Contains(out, "MITRE") {
		t.Fatalf("expected help output to mention recommend, got: %s", out)
	}
}

func TestRecommendCommand_Execute(t *testing.T) {
	defer resetRootCmd()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"recommend", "--os", "linux", "--limit", "5"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico recommend', got: %v", err)
	}
}

func TestRecommendCommand_JSONOutput(t *testing.T) {
	defer resetRootCmd()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"recommend", "--os", "linux", "--json", "--limit", "3"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for 'rico recommend --json', got: %v", err)
	}
}

func TestRecommendCommand_RemovedRLCommands(t *testing.T) {
	defer resetRootCmd()
	rootCmd.SetArgs([]string{"recommend", "train"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for removed 'train' command, got nil")
	}
	if !strings.Contains(err.Error(), "RL agent training and benchmark subcommands have been removed") {
		t.Fatalf("unexpected error message: %v", err)
	}

	rootCmd.SetArgs([]string{"recommend", "benchmark"})
	err = rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for removed 'benchmark' command, got nil")
	}
}

func TestRecommendCommand_UnifiedCatalogFiltering(t *testing.T) {
	defer resetRootCmd()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"recommend", "--technique", "T1059.001", "--json"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected nil error for technique T1059.001, got: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "T1059.001") {
		t.Fatalf("expected output to contain T1059.001 recommendation from Phase 14B, got: %s", out)
	}
}

func TestRecommendCommand_FromReportFindingChaining(t *testing.T) {
	defer resetRootCmd()
	tmpDir := t.TempDir()
	repPath := filepath.Join(tmpDir, "traffic_inventory.json")

	inv := webprobe.TrafficImportResult{
		Format: "har-1.2",
		Endpoints: []webprobe.DiscoveredEndpoint{
			{Path: "/graphql", Category: "graphql"},
		},
		Fingerprints: []webprobe.TechFingerprint{
			{Name: "Next.js", Evidence: "header:x-powered-by", RecommendedProbes: []string{"plugin-appsec-369-nextjs_middleware_subrequest_bypass"}},
		},
	}
	raw, _ := json.Marshal(inv)
	if err := os.WriteFile(repPath, raw, 0600); err != nil {
		t.Fatalf("write temp inventory: %v", err)
	}

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"recommend", "--from-report", repPath, "--json"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("rico recommend --from-report failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "plugin-appsec-076-graphql_introspection") || !strings.Contains(out, "plugin-appsec-369-nextjs_middleware_subrequest_bypass") {
		t.Fatalf("expected follow-up probes in output, got: %s", out)
	}
}
