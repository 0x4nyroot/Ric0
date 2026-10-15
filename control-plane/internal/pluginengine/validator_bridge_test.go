package pluginengine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestValidatorBridge_ValidPlugin(t *testing.T) {
	bridge := NewValidatorBridge()
	reg := NewPluginRegistry()

	tempDir, err := os.MkdirTemp("", "bridge_test_*")
	if err != nil {
		t.Fatalf("failed creating temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pyPath := filepath.Join(tempDir, "plugin.py")
	if err := os.WriteFile(pyPath, []byte("print('OK')"), 0644); err != nil {
		t.Fatalf("failed writing python file: %v", err)
	}

	p := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-bridge-valid", "T1082", "TA0007"),
		PyPath:   pyPath,
	}

	if err := bridge.ValidateAndRegister(reg, p); err != nil {
		t.Fatalf("expected valid plugin to register, got: %v", err)
	}

	if len(p.Checksum) != 64 {
		t.Fatalf("expected 64-char SHA256 checksum, got '%s'", p.Checksum)
	}

	if reg.Count() != 1 {
		t.Fatalf("expected 1 registered plugin, got %d", reg.Count())
	}
}

func TestValidatorBridge_CleanupNotMandatory_Rejected(t *testing.T) {
	bridge := NewValidatorBridge()
	reg := NewPluginRegistry()

	m := createMockManifest("plugin-no-cleanup", "T1082", "TA0007")
	m.Cleanup.Mandatory = false // Policy violation: cleanup must be mandatory!

	p := &RegisteredPlugin{
		Manifest: m,
	}

	err := bridge.ValidateAndRegister(reg, p)
	if err == nil {
		t.Fatal("expected ErrPluginRejected for non-mandatory cleanup, got nil")
	}

	if !errors.Is(err, ErrPluginRejected) {
		t.Fatalf("expected ErrPluginRejected, got: %v", err)
	}

	// Verify registry remains empty (fail-closed)
	if reg.Count() != 0 {
		t.Fatalf("fail-closed violation: rejected plugin was added to registry")
	}
}

func TestValidatorBridge_InvalidMitreID_Rejected(t *testing.T) {
	bridge := NewValidatorBridge()
	reg := NewPluginRegistry()

	m := createMockManifest("plugin-bad-mitre", "INVALID_TECH_ID", "TA0007")

	p := &RegisteredPlugin{
		Manifest: m,
	}

	err := bridge.ValidateAndRegister(reg, p)
	if err == nil {
		t.Fatal("expected ErrPluginRejected for bad MITRE technique ID, got nil")
	}

	if !errors.Is(err, ErrPluginRejected) {
		t.Fatalf("expected ErrPluginRejected, got: %v", err)
	}
	if reg.Count() != 0 {
		t.Fatalf("rejected plugin should not be in registry")
	}
}

func TestValidatorBridge_InvalidTimeout_Rejected(t *testing.T) {
	bridge := NewValidatorBridge()
	reg := NewPluginRegistry()

	m := createMockManifest("plugin-bad-timeout", "T1082", "TA0007")
	m.SafetyContract.TimeoutSeconds = 9999 // Max allowed is 300

	p := &RegisteredPlugin{
		Manifest: m,
	}

	err := bridge.ValidateAndRegister(reg, p)
	if err == nil {
		t.Fatal("expected ErrPluginRejected for excessive timeout, got nil")
	}

	if !errors.Is(err, ErrPluginRejected) {
		t.Fatalf("expected ErrPluginRejected, got: %v", err)
	}
}

func TestValidatorBridge_MissingEvidenceKeys_Rejected(t *testing.T) {
	bridge := NewValidatorBridge()
	reg := NewPluginRegistry()

	m := createMockManifest("plugin-no-keys", "T1082", "TA0007")
	m.EvidenceContract.ExpectedKeys = []string{} // Must not be empty

	p := &RegisteredPlugin{
		Manifest: m,
	}

	err := bridge.ValidateAndRegister(reg, p)
	if err == nil {
		t.Fatal("expected ErrPluginRejected for empty expected keys, got nil")
	}

	if !errors.Is(err, ErrPluginRejected) {
		t.Fatalf("expected ErrPluginRejected, got: %v", err)
	}
}
