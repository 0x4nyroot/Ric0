package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

var (
	ErrUnknownField         = errors.New("manifest contains unknown field")
	ErrUnsupportedVersion   = errors.New("unsupported manifest schema version")
	ErrInvalidManifest      = errors.New("invalid manifest structure")
)

const (
	SupportedSchemaVersion = "3.0"
	SchemaVersionV31       = "3.1"
)

// IsSupportedSchemaVersion reports whether version is a supported manifest schema version.
func IsSupportedSchemaVersion(version string) bool {
	return version == SupportedSchemaVersion || version == SchemaVersionV31
}

// Manifest defines the root contract of an Rric00 validation plugin,
// matching the specification defined in plan/PLUGIN_SPECIFICATION.md and v3.1 extensions.
type Manifest struct {
	SchemaVersion    string                     `yaml:"schema_version" json:"schema_version"`
	Metadata         Metadata                   `yaml:"metadata" json:"metadata"`
	MitreAttack      MitreAttack                `yaml:"mitre_attack" json:"mitre_attack"`
	Requirements     Requirements               `yaml:"requirements,omitempty" json:"requirements,omitempty"`
	SafetyContract   SafetyContract             `yaml:"safety_contract" json:"safety_contract"`
	Parameters       map[string]ParameterSchema `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	Cleanup          Cleanup                    `yaml:"cleanup,omitempty" json:"cleanup,omitempty"`
	EvidenceContract EvidenceContract           `yaml:"evidence_contract" json:"evidence_contract"`
	Execution        *ExecutionContract         `yaml:"execution,omitempty" json:"execution,omitempty"`
}

// ExecutionContract specifies the native C probe execution engine, exported symbol, and source file.
type ExecutionContract struct {
	Engine string `yaml:"engine" json:"engine"`
	Symbol string `yaml:"symbol" json:"symbol"`
	Source string `yaml:"source" json:"source"`
}

// Metadata holds identifying information about the plugin.
type Metadata struct {
	ID             string `yaml:"id" json:"id"`
	Name           string `yaml:"name" json:"name"`
	Version        string `yaml:"version" json:"version"`
	Author         string `yaml:"author" json:"author"`
	Description    string `yaml:"description" json:"description"`
	Category       string `yaml:"category" json:"category"`
	DomainFamily   string `yaml:"domain_family,omitempty" json:"domain_family,omitempty"`
	ExecutionLayer string `yaml:"execution_layer,omitempty" json:"execution_layer,omitempty"`
}

// MitreAttack maps the atomic validation plugin to the MITRE ATT&CK framework.
type MitreAttack struct {
	Tactic         string  `yaml:"tactic" json:"tactic"`
	TechniqueID    string  `yaml:"technique_id" json:"technique_id"`
	SubtechniqueID *string `yaml:"subtechnique_id" json:"subtechnique_id"`
	Matrix         string  `yaml:"matrix" json:"matrix"`
}

// Requirements specifies the execution prerequisites on the target host.
type Requirements struct {
	TargetOS           []string `yaml:"target_os" json:"target_os"`
	Architectures      []string `yaml:"architectures" json:"architectures"`
	PrivilegesRequired string   `yaml:"privileges_required" json:"privileges_required"`
	BinariesRequired   []string `yaml:"binaries_required,omitempty" json:"binaries_required,omitempty"`
}

// SafetyContract declares bounded resource consumption and operational safety limits.
type SafetyContract struct {
	TimeoutSeconds    int    `yaml:"timeout_seconds" json:"timeout_seconds"`
	Reversibility     string `yaml:"reversibility" json:"reversibility"`
	ImpactLevel       string `yaml:"impact_level" json:"impact_level"`
	RequiresNetwork   bool   `yaml:"requires_network" json:"requires_network"`
	SafetyTier        string `yaml:"safety_tier,omitempty" json:"safety_tier,omitempty"`
	RequiresScopeFlag string `yaml:"requires_scope_flag,omitempty" json:"requires_scope_flag,omitempty"`
	DryRunSupported   bool   `yaml:"dry_run_supported,omitempty" json:"dry_run_supported,omitempty"`
}

// ParameterSchema describes a configurable parameter accepted by the plugin.
type ParameterSchema struct {
	Type          string   `yaml:"type" json:"type"`
	Description   string   `yaml:"description" json:"description"`
	Default       any      `yaml:"default,omitempty" json:"default,omitempty"`
	Required      bool     `yaml:"required,omitempty" json:"required,omitempty"`
	Min           *float64 `yaml:"min,omitempty" json:"min,omitempty"`
	Max           *float64 `yaml:"max,omitempty" json:"max,omitempty"`
	Regex         string   `yaml:"regex,omitempty" json:"regex,omitempty"`
	AllowedValues []string `yaml:"allowed_values,omitempty" json:"allowed_values,omitempty"`
}

// Cleanup dictates the in-situ zero-residual cleanup actions required post-test.
type Cleanup struct {
	Mandatory       bool     `yaml:"mandatory" json:"mandatory"`
	ActionType      string   `yaml:"action_type" json:"action_type"`
	Description     string   `yaml:"description" json:"description"`
	CleanupCommands []string `yaml:"cleanup_commands,omitempty" json:"cleanup_commands,omitempty"`
}

// EvidenceContract specifies the expected schema of telemetry/evidence produced by the plugin.
type EvidenceContract struct {
	ExpectedKeys   []string `yaml:"expected_keys" json:"expected_keys"`
	SHA256Hashing  bool     `yaml:"sha256_hashing" json:"sha256_hashing"`
	FPFNCalibrated bool     `yaml:"fp_fn_calibrated,omitempty" json:"fp_fn_calibrated,omitempty"`
}

// ParseYAMLStrict parses a YAML document into a Manifest struct, strictly rejecting any unknown fields.
func ParseYAMLStrict(data []byte) (*Manifest, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: input YAML is empty", ErrInvalidManifest)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	var m Manifest
	if err := decoder.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}

	if !IsSupportedSchemaVersion(m.SchemaVersion) {
		return nil, fmt.Errorf("%w: got '%s', expected '%s' or '%s'", ErrUnsupportedVersion, m.SchemaVersion, SupportedSchemaVersion, SchemaVersionV31)
	}

	return &m, nil
}

// ToJSON converts the Manifest into pretty-printed JSON.
func (m *Manifest) ToJSON() ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}

// FromJSON parses a JSON document into a Manifest struct.
func FromJSON(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if !IsSupportedSchemaVersion(m.SchemaVersion) {
		return nil, fmt.Errorf("%w: got '%s', expected '%s' or '%s'", ErrUnsupportedVersion, m.SchemaVersion, SupportedSchemaVersion, SchemaVersionV31)
	}
	return &m, nil
}
