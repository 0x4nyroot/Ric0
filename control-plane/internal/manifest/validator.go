package manifest

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	ErrValidation            = errors.New("manifest validation failed")
	ErrNilManifest           = fmt.Errorf("%w: manifest cannot be nil", ErrValidation)
	ErrInvalidTimeout        = fmt.Errorf("%w: safety_contract.timeout_seconds must be between 5 and 300", ErrValidation)
	ErrInvalidReversibility  = fmt.Errorf("%w: safety_contract.reversibility must be 'full', 'partial', or 'read_only'", ErrValidation)
	ErrInvalidImpactLevel    = fmt.Errorf("%w: safety_contract.impact_level must be 'low', 'medium', or 'high'", ErrValidation)
	ErrInvalidMitreTactic    = fmt.Errorf("%w: mitre_attack.tactic must match format TAxxxx", ErrValidation)
	ErrInvalidMitreTechnique = fmt.Errorf("%w: mitre_attack.technique_id must match format Txxxx or Txxxx.xxx", ErrValidation)
	ErrInvalidTargetOS       = fmt.Errorf("%w: requirements.target_os cannot be empty and must specify supported OS", ErrValidation)
	ErrInvalidArchitecture   = fmt.Errorf("%w: requirements.architectures cannot be empty and must specify supported arch", ErrValidation)
	ErrInvalidPrivileges     = fmt.Errorf("%w: requirements.privileges_required must be 'user', 'root', or 'system'", ErrValidation)
	ErrCleanupNotMandatory   = fmt.Errorf("%w: cleanup.mandatory must be true (zero-residual guarantee)", ErrValidation)
	ErrInvalidCleanupAction  = fmt.Errorf("%w: cleanup.action_type must be 'in_situ', 'scripted', or 'reboot'", ErrValidation)
	ErrMissingEvidenceKeys   = fmt.Errorf("%w: evidence_contract.expected_keys must contain at least one key", ErrValidation)
	ErrInvalidMetadata       = fmt.Errorf("%w: metadata fields cannot be empty or invalid", ErrValidation)
	ErrInvalidSafetyTier     = fmt.Errorf("%w: safety_contract.safety_tier or requires_scope_flag is invalid", ErrValidation)
	ErrInvalidDomainFamily   = fmt.Errorf("%w: metadata.domain_family is invalid", ErrValidation)
	ErrInvalidExecutionLayer = fmt.Errorf("%w: metadata.execution_layer is invalid", ErrValidation)
)

var (
	reMitreTactic    = regexp.MustCompile(`^TA[0-9]{4}(\s*-\s*.+)?$`)
	reMitreTechnique = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	rePluginID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-_.]+$`)
)

// Validator inspects a Manifest against Rric00 security, safety, and operational contracts.
type Validator struct{}

// NewValidator creates a new manifest Validator.
func NewValidator() *Validator {
	return &Validator{}
}

// Validate executes all schema, safety, MITRE, system requirement, and cleanup assertions.
func (v *Validator) Validate(m *Manifest) error {
	if m == nil {
		return ErrNilManifest
	}

	// 1. Metadata validation
	if err := v.validateMetadata(&m.Metadata); err != nil {
		return err
	}

	// 2. MITRE ATT&CK validation
	if err := v.validateMitre(&m.MitreAttack); err != nil {
		return err
	}

	// 3. System requirements validation
	if err := v.validateRequirements(&m.Requirements); err != nil {
		return err
	}

	// 4. Safety contract validation
	if err := v.validateSafetyContract(&m.SafetyContract); err != nil {
		return err
	}

	// 5. Cleanup contract validation (Mandatory zero-residual check)
	if err := v.validateCleanup(&m.Cleanup); err != nil {
		return err
	}

	// 6. Evidence contract validation
	if err := v.validateEvidenceContract(&m.EvidenceContract); err != nil {
		return err
	}

	// 7. Execution contract validation (when present)
	if m.Execution != nil {
		if err := v.validateExecutionContract(m.Execution); err != nil {
			return err
		}
	}

	return nil
}

func (v *Validator) validateMetadata(meta *Metadata) error {
	if meta.ID == "" || !rePluginID.MatchString(meta.ID) {
		return fmt.Errorf("%w: metadata.id '%s' is empty or invalid", ErrInvalidMetadata, meta.ID)
	}
	if strings.TrimSpace(meta.Name) == "" {
		return fmt.Errorf("%w: metadata.name cannot be empty", ErrInvalidMetadata)
	}
	if strings.TrimSpace(meta.Version) == "" {
		return fmt.Errorf("%w: metadata.version cannot be empty", ErrInvalidMetadata)
	}
	if strings.TrimSpace(meta.Author) == "" {
		return fmt.Errorf("%w: metadata.author cannot be empty", ErrInvalidMetadata)
	}
	if strings.TrimSpace(meta.Description) == "" {
		return fmt.Errorf("%w: metadata.description cannot be empty", ErrInvalidMetadata)
	}
	if strings.TrimSpace(meta.Category) == "" {
		return fmt.Errorf("%w: metadata.category cannot be empty", ErrInvalidMetadata)
	}
	if meta.DomainFamily != "" {
		switch meta.DomainFamily {
		case "weblogic", "ad", "net", "cloud", "k8s", "cicd", "client", "proto":
		default:
			return fmt.Errorf("%w: got '%s'", ErrInvalidDomainFamily, meta.DomainFamily)
		}
	}
	if meta.ExecutionLayer != "" {
		switch meta.ExecutionLayer {
		case "native_c_probe", "cp_dag_playbook", "cp_dom_sidecar":
		default:
			return fmt.Errorf("%w: got '%s'", ErrInvalidExecutionLayer, meta.ExecutionLayer)
		}
	}
	return nil
}

func (v *Validator) validateMitre(mitre *MitreAttack) error {
	if !reMitreTactic.MatchString(mitre.Tactic) {
		return fmt.Errorf("%w: got '%s'", ErrInvalidMitreTactic, mitre.Tactic)
	}
	if !reMitreTechnique.MatchString(mitre.TechniqueID) {
		return fmt.Errorf("%w: got '%s'", ErrInvalidMitreTechnique, mitre.TechniqueID)
	}
	if mitre.Matrix == "" {
		mitre.Matrix = "Enterprise"
	}
	return nil
}

func (v *Validator) validateRequirements(req *Requirements) error {
	if len(req.TargetOS) == 0 {
		return ErrInvalidTargetOS
	}
	for _, osName := range req.TargetOS {
		switch osName {
		case "linux", "windows", "darwin":
		default:
			return fmt.Errorf("%w: unsupported OS '%s'", ErrInvalidTargetOS, osName)
		}
	}

	if len(req.Architectures) == 0 {
		return ErrInvalidArchitecture
	}
	for _, arch := range req.Architectures {
		switch arch {
		case "x86_64", "aarch64", "armv7l", "amd64", "arm64":
		default:
			return fmt.Errorf("%w: unsupported architecture '%s'", ErrInvalidArchitecture, arch)
		}
	}

	switch req.PrivilegesRequired {
	case "user", "root", "system":
	default:
		return fmt.Errorf("%w: got '%s'", ErrInvalidPrivileges, req.PrivilegesRequired)
	}

	return nil
}

func (v *Validator) validateSafetyContract(safety *SafetyContract) error {
	// Timeout must be between 5s and 300s
	if safety.TimeoutSeconds < 5 || safety.TimeoutSeconds > 300 {
		return fmt.Errorf("%w: got %d seconds", ErrInvalidTimeout, safety.TimeoutSeconds)
	}

	switch safety.Reversibility {
	case "full", "fully_reversible":
		safety.Reversibility = "full"
	case "partial", "read_only":
	default:
		return fmt.Errorf("%w: got '%s'", ErrInvalidReversibility, safety.Reversibility)
	}

	switch safety.ImpactLevel {
	case "low", "medium", "high":
	default:
		return fmt.Errorf("%w: got '%s'", ErrInvalidImpactLevel, safety.ImpactLevel)
	}

	if safety.SafetyTier != "" {
		switch safety.SafetyTier {
		case "safe_readonly":
			if safety.RequiresScopeFlag != "" {
				return fmt.Errorf("%w: safe_readonly cannot require scope flag '%s'", ErrInvalidSafetyTier, safety.RequiresScopeFlag)
			}
		case "controlled_canary_rollback":
			if safety.RequiresScopeFlag != "allow_controlled_mutation" {
				return fmt.Errorf("%w: controlled_canary_rollback requires requires_scope_flag='allow_controlled_mutation'", ErrInvalidSafetyTier)
			}
		default:
			return fmt.Errorf("%w: unknown safety_tier '%s'", ErrInvalidSafetyTier, safety.SafetyTier)
		}
	} else if safety.RequiresScopeFlag != "" {
		if safety.RequiresScopeFlag != "allow_controlled_mutation" {
			return fmt.Errorf("%w: unknown requires_scope_flag '%s'", ErrInvalidSafetyTier, safety.RequiresScopeFlag)
		}
	}

	return nil
}

func (v *Validator) validateCleanup(cleanup *Cleanup) error {
	// Zero-residual invariant: cleanup must be mandatory
	if !cleanup.Mandatory {
		return ErrCleanupNotMandatory
	}

	switch cleanup.ActionType {
	case "in_situ", "scripted", "reboot", "command":
	default:
		return fmt.Errorf("%w: got '%s'", ErrInvalidCleanupAction, cleanup.ActionType)
	}

	if len(strings.TrimSpace(cleanup.Description)) < 5 {
		return fmt.Errorf("%w: cleanup description must provide details (at least 5 characters)", ErrValidation)
	}

	return nil
}

func (v *Validator) validateEvidenceContract(evidence *EvidenceContract) error {
	if len(evidence.ExpectedKeys) == 0 {
		return ErrMissingEvidenceKeys
	}
	for _, key := range evidence.ExpectedKeys {
		if strings.TrimSpace(key) == "" {
			return fmt.Errorf("%w: expected evidence key cannot be blank", ErrMissingEvidenceKeys)
		}
	}
	return nil
}

var reProbeSymbol = regexp.MustCompile(`^g_probe_[a-zA-Z0-9_]+$`)

func (v *Validator) validateExecutionContract(exec *ExecutionContract) error {
	switch exec.Engine {
	case "native_c_probe", "c11":
	default:
		return fmt.Errorf("%w: execution.engine must be 'native_c_probe' or 'c11', got '%s'", ErrValidation, exec.Engine)
	}
	if !reProbeSymbol.MatchString(exec.Symbol) {
		return fmt.Errorf("%w: execution.symbol must match '^g_probe_[a-zA-Z0-9_]+$', got '%s'", ErrValidation, exec.Symbol)
	}
	if strings.TrimSpace(exec.Source) == "" {
		return fmt.Errorf("%w: execution.source cannot be empty", ErrValidation)
	}
	return nil
}

// Validate is a package-level helper that validates a manifest using the default Validator.
func Validate(m *Manifest) error {
	return NewValidator().Validate(m)
}

// ValidateYAML parses and validates a YAML manifest in a single step.
func ValidateYAML(data []byte) (*Manifest, error) {
	m, err := ParseYAMLStrict(data)
	if err != nil {
		return nil, err
	}
	if err := Validate(m); err != nil {
		return nil, err
	}
	return m, nil
}
