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

	// Read and base64-encode plugin.py
	if p.PyPath != "" {
		pyBytes, err := os.ReadFile(p.PyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed reading python code from '%s': %w", p.PyPath, err)
		}
		files["plugin.py"] = base64.StdEncoding.EncodeToString(pyBytes)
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
		Entrypoint: "plugin.py",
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
