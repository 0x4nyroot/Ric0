package pluginengine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rric00/control-plane/internal/manifest"
)

var (
	ErrMissingPythonEntrypoint = errors.New("pluginengine: missing plugin.py entrypoint")
)

// FilesystemLoader scans the local directory tree, parses manifests, and populates the PluginRegistry.
type FilesystemLoader struct {
	rootDir string
}

// NewFilesystemLoader creates a new filesystem-backed plugin manifest loader.
func NewFilesystemLoader(rootDir string) *FilesystemLoader {
	return &FilesystemLoader{
		rootDir: rootDir,
	}
}

// computeFileSHA256 returns the hex-encoded SHA-256 digest of a file.
func computeFileSHA256(path string) (string, error) {
	cleanPath := filepath.Clean(path)
	f, err := os.Open(cleanPath)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = f.Close()
	}()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// Load recursively scans rootDir for plugin.yaml files, validates corresponding plugin.py,
// computes forensic hashes, and registers all discovered plugins into registry.
func (l *FilesystemLoader) Load(registry *PluginRegistry) (int, error) {
	if registry == nil {
		return 0, errors.New("pluginengine: registry cannot be nil")
	}

	count := 0
	err := filepath.WalkDir(l.rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			return nil
		}

		// Look for plugin.yaml files
		if d.Name() != "plugin.yaml" {
			return nil
		}

		dir := filepath.Dir(path)
		yamlBytes, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return fmt.Errorf("failed reading manifest '%s': %w", path, err)
		}

		parsedManifest, err := manifest.ParseYAMLStrict(yamlBytes)
		if err != nil {
			return fmt.Errorf("invalid manifest at '%s': %w", path, err)
		}

		// Verify probe.c, plugin.c, or plugin.py exists in same directory
		probeCPath := filepath.Join(dir, "probe.c")
		pluginCPath := filepath.Join(dir, "plugin.c")
		pyPath := filepath.Join(dir, "plugin.py")

		var resolvedCPath, resolvedPyPath string
		var targetCodePath string

		if _, err := os.Stat(probeCPath); err == nil {
			resolvedCPath = probeCPath
			targetCodePath = probeCPath
		} else if _, err := os.Stat(pluginCPath); err == nil {
			resolvedCPath = pluginCPath
			targetCodePath = pluginCPath
		}

		if _, err := os.Stat(pyPath); err == nil {
			resolvedPyPath = pyPath
			if targetCodePath == "" {
				targetCodePath = pyPath
			}
		}

		if targetCodePath == "" {
			return fmt.Errorf("%w: neither 'probe.c' / 'plugin.c' nor 'plugin.py' found for plugin '%s'", ErrMissingPythonEntrypoint, parsedManifest.Metadata.ID)
		}

		// Compute cryptographic SHA-256 for code integrity
		codeHash, err := computeFileSHA256(targetCodePath)
		if err != nil {
			return fmt.Errorf("failed computing hash for '%s': %w", targetCodePath, err)
		}

		regPlugin := &RegisteredPlugin{
			Manifest: parsedManifest,
			Dir:      dir,
			CPath:    resolvedCPath,
			PyPath:   resolvedPyPath,
			YamlPath: path,
			Checksum: codeHash,
		}

		if err := registry.Register(regPlugin); err != nil {
			return fmt.Errorf("failed registering plugin '%s': %w", parsedManifest.Metadata.ID, err)
		}

		count++
		return nil
	})

	if err != nil {
		return count, err
	}

	return count, nil
}
