package pluginengine

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	ErrBundleTampered = errors.New("pluginengine: bundle SHA-256 integrity mismatch")
	ErrEmptyFiles     = errors.New("pluginengine: bundle must contain at least one file")
)

// PluginBundle packages a validation plugin, its entrypoint, files, and parameters in RAM.
type PluginBundle struct {
	PluginID     string            `json:"plugin_id"`
	Entrypoint   string            `json:"entrypoint"`
	Files        map[string]string `json:"files"` // filename -> base64 encoded payload
	Parameters   map[string]any    `json:"parameters"`
	Timeout      int               `json:"timeout"`
	BundleSHA256 string            `json:"bundle_sha256"`
	Compressed   bool              `json:"compressed,omitempty"`
	Standalone   bool              `json:"standalone,omitempty"`
}

// PluginBundler creates in-memory deployable payload packages for wire transport.
type PluginBundler struct{}

// NewPluginBundler instantiates a new PluginBundler.
func NewPluginBundler() *PluginBundler {
	return &PluginBundler{}
}

// BundlePlugin packages the given RegisteredPlugin into an in-memory PluginBundle.
func (b *PluginBundler) BundlePlugin(p *RegisteredPlugin, params map[string]any) (*PluginBundle, []byte, error) {
	if p == nil || p.Manifest == nil {
		return nil, nil, ErrNilPlugin
	}

	files := make(map[string]string)
	entrypoint := "plugin.py"

	// Read and base64-encode plugin.c if present
	if p.CPath != "" {
		cBytes, err := os.ReadFile(p.CPath)
		if err == nil {
			files["plugin.c"] = base64.StdEncoding.EncodeToString(cBytes)
			entrypoint = "plugin.c"
		}
	}

	// Read and base64-encode plugin.py if present
	if p.PyPath != "" {
		pyBytes, err := os.ReadFile(p.PyPath)
		if err != nil && p.CPath == "" {
			return nil, nil, fmt.Errorf("failed reading python code from '%s': %w", p.PyPath, err)
		}
		if err == nil {
			files["plugin.py"] = base64.StdEncoding.EncodeToString(pyBytes)
		}
	}

	// Read and base64-encode plugin.yaml if present
	if p.YamlPath != "" {
		yamlBytes, err := os.ReadFile(p.YamlPath)
		if err == nil {
			files["plugin.yaml"] = base64.StdEncoding.EncodeToString(yamlBytes)
		}
	}

	if len(files) == 0 {
		return nil, nil, ErrEmptyFiles
	}

	if params == nil {
		params = make(map[string]any)
	}

	timeout := p.Manifest.SafetyContract.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}

	bundle := &PluginBundle{
		PluginID:   p.Manifest.Metadata.ID,
		Entrypoint: entrypoint,
		Files:      files,
		Parameters: params,
		Timeout:    timeout,
	}

	// Compute canonical hash of bundle content (excluding BundleSHA256 field itself)
	rawPreHash, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("failed marshaling bundle pre-hash: %w", err)
	}

	h := sha256.Sum256(rawPreHash)
	bundle.BundleSHA256 = hex.EncodeToString(h[:])

	// Final bundle serialization
	finalJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("failed marshaling final bundle: %w", err)
	}

	return bundle, finalJSON, nil
}

// CompressBundle compresses raw bundle JSON using gzip for wire efficiency.
func (b *PluginBundler) CompressBundle(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecompressBundle decompresses gzip-compressed bundle payload.
func (b *PluginBundler) DecompressBundle(data []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gr.Close() }()

	return io.ReadAll(gr)
}

// UnpackBundle parses and cryptographically verifies an incoming bundle payload.
func (b *PluginBundler) UnpackBundle(data []byte) (*PluginBundle, error) {
	var bundle PluginBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("invalid bundle JSON: %w", err)
	}

	expectedSHA := bundle.BundleSHA256
	if expectedSHA == "" {
		return nil, fmt.Errorf("%w: missing bundle_sha256", ErrBundleTampered)
	}

	// Verify cryptographic hash integrity
	verifyCopy := bundle
	verifyCopy.BundleSHA256 = ""
	verifyCopy.Compressed = false

	rawPreHash, err := json.Marshal(verifyCopy)
	if err != nil {
		return nil, err
	}

	h := sha256.Sum256(rawPreHash)
	computedSHA := hex.EncodeToString(h[:])

	if computedSHA != expectedSHA {
		return nil, fmt.Errorf("%w: computed %s != expected %s", ErrBundleTampered, computedSHA, expectedSHA)
	}

	return &bundle, nil
}

// StandaloneHarnessCode is the embedded Python runner script injected into standalone bundles.
const StandaloneHarnessCode = `"""
Rric00 Standalone In-Memory Runner Harness.
Executes bundled validation plugins in zero-dependency ephemeral environments.
"""
import sys
import os
import json
import importlib.util

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

def main():
    params_file = os.path.join(current_dir, "parameters.json")
    params = {}
    if os.path.exists(params_file):
        try:
            with open(params_file, "r", encoding="utf-8") as f:
                params = json.load(f)
        except Exception:
            params = {}

    plugin_py = os.path.join(current_dir, "plugin.py")
    if not os.path.exists(plugin_py):
        print(json.dumps({"status": "FAILED", "message": "plugin.py not found in bundle"}))
        sys.exit(1)

    spec = importlib.util.spec_from_file_location("rico_bundled_plugin", plugin_py)
    if not spec or not spec.loader:
        print(json.dumps({"status": "FAILED", "message": "Failed loading module spec"}))
        sys.exit(1)

    mod = importlib.util.module_from_spec(spec)
    sys.modules["rico_bundled_plugin"] = mod
    spec.loader.exec_module(mod)

    from rico_validation_sdk.base import SecurityValidationPlugin
    target_cls = None
    for attr_name in dir(mod):
        attr = getattr(mod, attr_name)
        if isinstance(attr, type) and issubclass(attr, SecurityValidationPlugin) and attr is not SecurityValidationPlugin:
            target_cls = attr
            break

    if not target_cls:
        print(json.dumps({"status": "FAILED", "message": "No SecurityValidationPlugin subclass found in plugin.py"}))
        sys.exit(1)

    plugin = target_cls(parameters=params)
    task_id = os.environ.get("RRIC00_TASK_ID", "task-standalone-run")
    result_json = plugin.run_safe(task_id)
    print(result_json)

if __name__ == "__main__":
    main()
`

func resolveSDKRoot(sdkDir string) string {
	if sdkDir != "" {
		if info, err := os.Stat(sdkDir); err == nil && info.IsDir() {
			return sdkDir
		}
	}
	current, err := os.Getwd()
	if err != nil {
		return "plugins/sdk/python"
	}
	for i := 0; i < 5; i++ {
		candidate := filepath.Join(current, "plugins", "sdk", "python")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return "plugins/sdk/python"
}

// BundlePluginStandalone packages the plugin along with embedded SDK modules and harness.py
// to enable isolated in-memory execution without external host SDK dependencies.
func (b *PluginBundler) BundlePluginStandalone(p *RegisteredPlugin, params map[string]any, sdkDir string) (*PluginBundle, []byte, error) {
	if p == nil || p.Manifest == nil {
		return nil, nil, ErrNilPlugin
	}

	files := make(map[string]string)

	// 1. Read and base64-encode plugin.py
	if p.PyPath != "" {
		pyBytes, err := os.ReadFile(p.PyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed reading python code from '%s': %w", p.PyPath, err)
		}
		files["plugin.py"] = base64.StdEncoding.EncodeToString(pyBytes)
	}

	// 2. Read and base64-encode plugin.yaml if present
	if p.YamlPath != "" {
		yamlBytes, err := os.ReadFile(p.YamlPath)
		if err == nil {
			files["plugin.yaml"] = base64.StdEncoding.EncodeToString(yamlBytes)
		}
	}

	if len(files) == 0 {
		return nil, nil, ErrEmptyFiles
	}

	// 3. Embed rico_validation_sdk files
	resolvedSDK := resolveSDKRoot(sdkDir)
	sdkFiles := []string{
		"rico_validation_sdk/__init__.py",
		"rico_validation_sdk/base.py",
		"rico_validation_sdk/cleanup.py",
		"rico_validation_sdk/evidence.py",
		"rico_validation_sdk/sandbox.py",
		"rico_validation_sdk/telemetry.py",
	}

	for _, relFile := range sdkFiles {
		fullPath := filepath.Join(resolvedSDK, relFile)
		content, err := os.ReadFile(fullPath)
		if err == nil {
			files[relFile] = base64.StdEncoding.EncodeToString(content)
		}
	}

	// 4. Inject harness.py entrypoint
	files["harness.py"] = base64.StdEncoding.EncodeToString([]byte(StandaloneHarnessCode))

	if params == nil {
		params = make(map[string]any)
	}

	// 5. Serialize parameters.json into files
	paramsJSON, err := json.Marshal(params)
	if err == nil {
		files["parameters.json"] = base64.StdEncoding.EncodeToString(paramsJSON)
	}

	timeout := p.Manifest.SafetyContract.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}

	bundle := &PluginBundle{
		PluginID:   p.Manifest.Metadata.ID,
		Entrypoint: "harness.py",
		Files:      files,
		Parameters: params,
		Timeout:    timeout,
		Standalone: true,
	}

	rawPreHash, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("failed marshaling standalone bundle pre-hash: %w", err)
	}

	h := sha256.Sum256(rawPreHash)
	bundle.BundleSHA256 = hex.EncodeToString(h[:])

	finalJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("failed marshaling final standalone bundle: %w", err)
	}

	return bundle, finalJSON, nil
}
