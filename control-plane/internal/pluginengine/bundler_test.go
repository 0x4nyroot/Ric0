package pluginengine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPluginBundler_BundleAndUnpack_Success(t *testing.T) {
	bundler := NewPluginBundler()

	tempDir, err := os.MkdirTemp("", "bundle_test_*")
	if err != nil {
		t.Fatalf("failed creating temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pyPath := filepath.Join(tempDir, "plugin.py")
	pyCode := "print('Hello from test plugin bundle')"
	if err := os.WriteFile(pyPath, []byte(pyCode), 0644); err != nil {
		t.Fatalf("failed writing python file: %v", err)
	}

	p := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-t1082-bundle", "T1082", "TA0007"),
		PyPath:   pyPath,
	}

	params := map[string]any{"inspect_cpu_info": true}
	bundle, rawJSON, err := bundler.BundlePlugin(p, params)
	if err != nil {
		t.Fatalf("BundlePlugin failed: %v", err)
	}

	if bundle.PluginID != "plugin-t1082-bundle" {
		t.Fatalf("unexpected plugin ID: %s", bundle.PluginID)
	}
	if len(bundle.BundleSHA256) != 64 {
		t.Fatalf("expected 64-character SHA256, got: %s", bundle.BundleSHA256)
	}

	// Verify base64 file content
	encodedPy, ok := bundle.Files["plugin.py"]
	if !ok {
		t.Fatal("missing plugin.py in bundle.Files")
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(encodedPy)
	if err != nil || string(decodedBytes) != pyCode {
		t.Fatalf("base64 decode mismatch: expected '%s', got '%s'", pyCode, string(decodedBytes))
	}

	// Unpack and verify
	unpacked, err := bundler.UnpackBundle(rawJSON)
	if err != nil {
		t.Fatalf("UnpackBundle failed: %v", err)
	}
	if unpacked.PluginID != bundle.PluginID || unpacked.BundleSHA256 != bundle.BundleSHA256 {
		t.Fatalf("unpacked bundle mismatch")
	}
}

func TestPluginBundler_CompressionRoundtrip(t *testing.T) {
	bundler := NewPluginBundler()
	originalData := []byte(`{"plugin_id":"test","large_content":"` + string(make([]byte, 1000)) + `"}`)

	compressed, err := bundler.CompressBundle(originalData)
	if err != nil {
		t.Fatalf("CompressBundle failed: %v", err)
	}

	if len(compressed) >= len(originalData) {
		t.Fatalf("expected compressed size (%d) < original size (%d)", len(compressed), len(originalData))
	}

	decompressed, err := bundler.DecompressBundle(compressed)
	if err != nil {
		t.Fatalf("DecompressBundle failed: %v", err)
	}

	if string(decompressed) != string(originalData) {
		t.Fatalf("decompression mismatch")
	}
}

func TestPluginBundler_TamperDetection(t *testing.T) {
	bundler := NewPluginBundler()

	tempDir, err := os.MkdirTemp("", "bundle_tamper_*")
	if err != nil {
		t.Fatalf("failed creating temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pyPath := filepath.Join(tempDir, "plugin.py")
	if err := os.WriteFile(pyPath, []byte("print('original')"), 0644); err != nil {
		t.Fatalf("failed writing python file: %v", err)
	}

	p := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-tamper", "T1082", "TA0007"),
		PyPath:   pyPath,
	}

	_, rawJSON, err := bundler.BundlePlugin(p, nil)
	if err != nil {
		t.Fatalf("BundlePlugin failed: %v", err)
	}

	// Tamper with bundle files
	var bundleMap map[string]any
	if err := json.Unmarshal(rawJSON, &bundleMap); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	files := bundleMap["files"].(map[string]any)
	files["plugin.py"] = base64.StdEncoding.EncodeToString([]byte("print('malicious tamper')"))
	tamperedJSON, _ := json.Marshal(bundleMap)

	// Attempt unpack of tampered bundle
	_, err = bundler.UnpackBundle(tamperedJSON)
	if err == nil {
		t.Fatal("expected ErrBundleTampered on tampered payload, got nil")
	}
	if !errors.Is(err, ErrBundleTampered) {
		t.Fatalf("expected ErrBundleTampered, got: %v", err)
	}
}

func TestPluginBundler_BundlePluginStandalone_Success(t *testing.T) {
	bundler := NewPluginBundler()

	tempDir, err := os.MkdirTemp("", "bundle_standalone_test_*")
	if err != nil {
		t.Fatalf("failed creating temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pyPath := filepath.Join(tempDir, "plugin.py")
	pyCode := `from rico_validation_sdk import SecurityValidationPlugin

class DummyPlugin(SecurityValidationPlugin):
    def execute(self):
        return "SUCCESS"
`
	if err := os.WriteFile(pyPath, []byte(pyCode), 0644); err != nil {
		t.Fatalf("failed writing python file: %v", err)
	}

	p := &RegisteredPlugin{
		Manifest: createMockManifest("plugin-t1082-standalone", "T1082", "TA0007"),
		PyPath:   pyPath,
	}

	params := map[string]any{"test_param": "val"}
	bundle, rawJSON, err := bundler.BundlePluginStandalone(p, params, "")
	if err != nil {
		t.Fatalf("BundlePluginStandalone failed: %v", err)
	}

	if !bundle.Standalone {
		t.Fatal("expected bundle.Standalone to be true")
	}
	if bundle.Entrypoint != "harness.py" {
		t.Fatalf("expected entrypoint harness.py, got %s", bundle.Entrypoint)
	}

	// Verify required standalone files
	requiredFiles := []string{
		"plugin.py",
		"harness.py",
		"parameters.json",
		"rico_validation_sdk/__init__.py",
		"rico_validation_sdk/base.py",
		"rico_validation_sdk/cleanup.py",
		"rico_validation_sdk/telemetry.py",
	}

	for _, rf := range requiredFiles {
		if _, ok := bundle.Files[rf]; !ok {
			t.Errorf("missing standalone bundle file: %s", rf)
		}
	}

	// Unpack and verify integrity
	unpacked, err := bundler.UnpackBundle(rawJSON)
	if err != nil {
		t.Fatalf("UnpackBundle standalone failed: %v", err)
	}
	if unpacked.PluginID != bundle.PluginID || unpacked.BundleSHA256 != bundle.BundleSHA256 {
		t.Fatalf("unpacked standalone mismatch: expected %s / %s, got %s / %s",
			bundle.PluginID, bundle.BundleSHA256, unpacked.PluginID, unpacked.BundleSHA256)
	}
}

func TestPluginBundler_NativeCPlugin(t *testing.T) {
	tempDir := t.TempDir()
	cPath := filepath.Join(tempDir, "plugin.c")
	yamlPath := filepath.Join(tempDir, "plugin.yaml")

	cCode := "#include <stdio.h>\nint main() { return 0; }\n"
	if err := os.WriteFile(cPath, []byte(cCode), 0644); err != nil {
		t.Fatalf("failed writing plugin.c: %v", err)
	}

	manifestYAML := `schema_version: "3.0"
metadata:
  id: "plugin-native-c-probe"
  name: "Native C Probe"
  version: "1.0.0"
mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1082"
safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
`
	if err := os.WriteFile(yamlPath, []byte(manifestYAML), 0644); err != nil {
		t.Fatalf("failed writing plugin.yaml: %v", err)
	}

	loader := NewFilesystemLoader(tempDir)
	registry := NewPluginRegistry()
	count, err := loader.Load(registry)
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 plugin loaded, got %d", count)
	}

	plugin, ok := registry.Get("plugin-native-c-probe")
	if !ok || plugin == nil {
		t.Fatal("plugin not found in registry")
	}
	if plugin.CPath != cPath {
		t.Fatalf("expected CPath '%s', got '%s'", cPath, plugin.CPath)
	}

	bundler := NewPluginBundler()
	bundle, rawJSON, err := bundler.BundlePlugin(plugin, map[string]any{"test": true})
	if err != nil {
		t.Fatalf("BundlePlugin failed: %v", err)
	}
	if bundle.Entrypoint != "plugin.c" {
		t.Fatalf("expected Entrypoint 'plugin.c', got '%s'", bundle.Entrypoint)
	}
	if _, ok := bundle.Files["plugin.c"]; !ok {
		t.Fatal("missing plugin.c in bundle.Files")
	}

	unpacked, err := bundler.UnpackBundle(rawJSON)
	if err != nil {
		t.Fatalf("UnpackBundle failed: %v", err)
	}
	if unpacked.Entrypoint != "plugin.c" {
		t.Fatalf("expected unpacked Entrypoint 'plugin.c', got '%s'", unpacked.Entrypoint)
	}
}


