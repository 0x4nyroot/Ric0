package pluginengine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/rric00/control-plane/internal/manifest"
)

var (
	ErrPluginRejected = errors.New("pluginengine: plugin rejected by safety contract gate")
)

// ValidatorBridge integrates manifest safety assertions and cryptographic hash computation
// into the plugin admission and registration pipeline.
type ValidatorBridge struct {
	validator *manifest.Validator
}

// NewValidatorBridge creates a new ValidatorBridge instance.
func NewValidatorBridge() *ValidatorBridge {
	return &ValidatorBridge{
		validator: manifest.NewValidator(),
	}
}

// fileHash computes SHA-256 hex string for a file if path exists.
func fileHash(path string) (string, error) {
	if path == "" {
		return "", errors.New("file path is empty")
	}
	cleanPath := filepath.Clean(path)
	f, err := os.Open(cleanPath)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = f.Close()
	}()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateAndEnrich verifies the plugin manifest against strict safety, MITRE, and cleanup contracts.
// If valid, calculates and attaches cryptographic checksums to the RegisteredPlugin.
func (b *ValidatorBridge) ValidateAndEnrich(p *RegisteredPlugin) error {
	if p == nil {
		return fmt.Errorf("%w: registered plugin cannot be nil", ErrPluginRejected)
	}
	if p.Manifest == nil {
		return fmt.Errorf("%w: plugin manifest cannot be nil", ErrPluginRejected)
	}

	// 1. Strict Contract Validation
	if err := b.validator.Validate(p.Manifest); err != nil {
		return fmt.Errorf("%w: %v", ErrPluginRejected, err)
	}

	// 2. Cryptographic Code and Manifest Checksum Verification
	if p.CPath != "" {
		cDigest, err := fileHash(p.CPath)
		if err != nil {
			return fmt.Errorf("%w: failed computing C code checksum: %v", ErrPluginRejected, err)
		}
		p.Checksum = cDigest
	} else if p.PyPath != "" {
		pyDigest, err := fileHash(p.PyPath)
		if err != nil {
			return fmt.Errorf("%w: failed computing Python code checksum: %v", ErrPluginRejected, err)
		}
		p.Checksum = pyDigest
	}

	if p.Checksum == "" && p.YamlPath != "" {
		yamlDigest, err := fileHash(p.YamlPath)
		if err == nil {
			p.Checksum = yamlDigest
		}
	}

	return nil
}

// ValidateAndRegister executes the contract validation gate and, if passed, registers the plugin.
// If contract validation fails, registration is strictly aborted (fail-closed).
func (b *ValidatorBridge) ValidateAndRegister(registry *PluginRegistry, p *RegisteredPlugin) error {
	if registry == nil {
		return errors.New("pluginengine: registry cannot be nil")
	}

	if err := b.ValidateAndEnrich(p); err != nil {
		return err
	}

	return registry.Register(p)
}
