package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/permgraph"
)

func TestCLI_GraphCommandRegisteredAndAnalyzesJSON(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Name() == "graph" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected 'graph' command registered on rootCmd")
	}

	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "posture.json")
	outPath := filepath.Join(tmpDir, "paths.mmd")

	in := permgraph.GraphInput{
		Nodes: []permgraph.Node{
			{ID: "ad:user/dev1", Kind: "user", Domain: "ad", IsEntryPoint: true},
			{ID: "ad:group/domain-admins", Kind: "group", Domain: "ad", IsPrivileged: true},
		},
		Edges: []permgraph.Edge{
			{From: "ad:user/dev1", To: "ad:group/domain-admins", Relation: "WRITE_DACL"},
		},
	}
	raw, _ := json.Marshal(in)
	if err := os.WriteFile(inPath, raw, 0600); err != nil {
		t.Fatalf("write posture json: %v", err)
	}

	origFile, origOut, origMmd := graphFilePath, graphOutPath, graphMermaid
	defer func() {
		graphFilePath, graphOutPath, graphMermaid = origFile, origOut, origMmd
	}()

	graphFilePath = inPath
	graphOutPath = outPath
	graphMermaid = true

	if err := handleGraphCommand(nil); err != nil {
		t.Fatalf("handleGraphCommand failed: %v", err)
	}
	mmd, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(mmd), "flowchart LR") || !strings.Contains(string(mmd), "WRITE_DACL") {
		t.Fatalf("unexpected Mermaid export: err=%v content=%s", err, string(mmd))
	}
}
