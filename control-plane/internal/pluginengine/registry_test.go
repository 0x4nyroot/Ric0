package pluginengine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/rric00/control-plane/internal/manifest"
)

func createMockManifest(id, techID, tactic string) *manifest.Manifest {
	return &manifest.Manifest{
		SchemaVersion: "3.0",
		Metadata: manifest.Metadata{
			ID:          id,
			Name:        "Test Plugin " + id,
			Version:     "1.0.0",
			Author:      "Rric00 Team",
			Description: "Test plugin for unit testing",
			Category:    "discovery",
		},
		MitreAttack: manifest.MitreAttack{
			Tactic:      tactic,
			TechniqueID: techID,
			Matrix:      "Enterprise",
		},
		Requirements: manifest.Requirements{
			TargetOS:           []string{"linux"},
			Architectures:      []string{"x86_64"},
			PrivilegesRequired: "user",
		},
		SafetyContract: manifest.SafetyContract{
			TimeoutSeconds:  15,
			Reversibility:   "read_only",
			ImpactLevel:     "low",
			RequiresNetwork: false,
		},
		Cleanup: manifest.Cleanup{
			Mandatory:   true,
			ActionType:  "in_situ",
			Description: "Cleanup test artifacts",
		},
		EvidenceContract: manifest.EvidenceContract{
			ExpectedKeys:  []string{"output"},
			SHA256Hashing: true,
		},
	}
}

func TestPluginRegistry_CRUDAndIndex(t *testing.T) {
	reg := NewPluginRegistry()

	p1 := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-t1082-a", "T1082", "TA0007"),
		PyPath:   "/path/a/plugin.py",
		YamlPath: "/path/a/plugin.yaml",
		Checksum: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}

	p2 := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-t1082-b", "T1082", "TA0007"),
		PyPath:   "/path/b/plugin.py",
		YamlPath: "/path/b/plugin.yaml",
		Checksum: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}

	p3 := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-t1057", "T1057", "TA0007"),
		PyPath:   "/path/c/plugin.py",
		YamlPath: "/path/c/plugin.yaml",
		Checksum: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
	}

	// 1. Register
	if err := reg.Register(p1); err != nil {
		t.Fatalf("failed registering p1: %v", err)
	}
	if err := reg.Register(p2); err != nil {
		t.Fatalf("failed registering p2: %v", err)
	}
	if err := reg.Register(p3); err != nil {
		t.Fatalf("failed registering p3: %v", err)
	}

	// Duplicate rejection
	if err := reg.Register(p1); !errors.Is(err, ErrDuplicatePluginID) {
		t.Fatalf("expected ErrDuplicatePluginID, got: %v", err)
	}

	// Count
	if reg.Count() != 3 {
		t.Fatalf("expected 3 plugins, got %d", reg.Count())
	}

	// 2. Get by ID
	found, ok := reg.Get("plugin-t1082-a")
	if !ok || found.Manifest.Metadata.ID != "plugin-t1082-a" {
		t.Fatalf("failed getting plugin by ID")
	}

	// 3. Get by Technique (T1082 has 2 plugins)
	t1082List := reg.GetByTechnique("T1082")
	if len(t1082List) != 2 {
		t.Fatalf("expected 2 plugins for T1082, got %d", len(t1082List))
	}

	// 4. Get by Tactic (TA0007 has 3 plugins)
	ta0007List := reg.GetByTactic("TA0007")
	if len(ta0007List) != 3 {
		t.Fatalf("expected 3 plugins for TA0007, got %d", len(ta0007List))
	}

	// 5. List
	all := reg.List()
	if len(all) != 3 {
		t.Fatalf("expected 3 plugins from List(), got %d", len(all))
	}
}

func TestPluginRegistry_ConcurrentAccess(t *testing.T) {
	reg := NewPluginRegistry()
	const numGoroutines = 20
	const itemsPerGoroutine = 10

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for g := 0; g < numGoroutines; g++ {
		go func(gID int) {
			defer wg.Done()
			for i := 0; i < itemsPerGoroutine; i++ {
				id := fmt.Sprintf("plugin-g%d-%d", gID, i)
				p := &RegisteredPlugin{
					Manifest: createMockManifest(id, "T1000", "TA0001"),
				}
				_ = reg.Register(p)
				_, _ = reg.Get(id)
				_ = reg.GetByTechnique("T1000")
				_ = reg.Count()
			}
		}(g)
	}

	wg.Wait()
	if reg.Count() != numGoroutines*itemsPerGoroutine {
		t.Fatalf("expected %d plugins, got %d", numGoroutines*itemsPerGoroutine, reg.Count())
	}
}

func TestFilesystemLoader_Success(t *testing.T) {
	// Create temporary directory structure with a valid plugin
	tempDir, err := os.MkdirTemp("", "rric00_plugins_test_*")
	if err != nil {
		t.Fatalf("failed creating temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pDir := filepath.Join(tempDir, "discovery", "t1082")
	if err := os.MkdirAll(pDir, 0755); err != nil {
		t.Fatalf("failed creating plugin dir: %v", err)
	}

	yamlContent := `
schema_version: "3.0"
metadata:
  id: plugin-fs-test
  name: FS Test Plugin
  version: 1.0.0
  author: Testing
  description: Valid plugin description for testing
  category: discovery
mitre_attack:
  tactic: TA0007
  technique_id: T1082
  matrix: Enterprise
requirements:
  target_os: ["linux"]
  architectures: ["x86_64"]
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: Clean temporary artifacts
evidence_contract:
  expected_keys: ["output"]
  sha256_hashing: true
`
	if err := os.WriteFile(filepath.Join(pDir, "plugin.yaml"), []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed writing plugin.yaml: %v", err)
	}

	pyContent := `print("Hello Rric00")`
	if err := os.WriteFile(filepath.Join(pDir, "plugin.py"), []byte(pyContent), 0644); err != nil {
		t.Fatalf("failed writing plugin.py: %v", err)
	}

	reg := NewPluginRegistry()
	loader := NewFilesystemLoader(tempDir)
	count, err := loader.Load(reg)
	if err != nil {
		t.Fatalf("loader failed: %v", err)
	}

	if count != 1 || reg.Count() != 1 {
		t.Fatalf("expected 1 plugin loaded, got count=%d, reg=%d", count, reg.Count())
	}

	loaded, ok := reg.Get("plugin-fs-test")
	if !ok || loaded.Checksum == "" {
		t.Fatalf("expected loaded plugin with valid checksum")
	}
}

func TestFilesystemLoader_MissingPythonEntrypoint(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "rric00_missing_py_*")
	if err != nil {
		t.Fatalf("failed creating temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pDir := filepath.Join(tempDir, "broken")
	if err := os.MkdirAll(pDir, 0755); err != nil {
		t.Fatalf("failed creating plugin dir: %v", err)
	}

	yamlContent := `
schema_version: "3.0"
metadata:
  id: plugin-broken
  name: Broken Plugin
  version: 1.0.0
  author: Testing
  description: Plugin without python entrypoint
  category: discovery
mitre_attack:
  tactic: TA0007
  technique_id: T1082
  matrix: Enterprise
requirements:
  target_os: ["linux"]
  architectures: ["x86_64"]
  privileges_required: user
safety_contract:
  timeout_seconds: 30
  reversibility: read_only
  impact_level: low
  requires_network: false
cleanup:
  mandatory: true
  action_type: in_situ
  description: Clean temporary artifacts
evidence_contract:
  expected_keys: ["output"]
  sha256_hashing: true
`
	if err := os.WriteFile(filepath.Join(pDir, "plugin.yaml"), []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed writing plugin.yaml: %v", err)
	}
	// Note: plugin.py is intentionally NOT created

	reg := NewPluginRegistry()
	loader := NewFilesystemLoader(tempDir)
	_, err = loader.Load(reg)
	if !errors.Is(err, ErrMissingPythonEntrypoint) {
		t.Fatalf("expected ErrMissingPythonEntrypoint, got: %v", err)
	}
}
