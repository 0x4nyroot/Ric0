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

