package manifest

import (
	"errors"
	"testing"
)

func validTestManifest() *Manifest {
	return &Manifest{
		SchemaVersion: "3.0",
		Metadata: Metadata{
			ID:          "plugin-mitre-t1082-sysinfo",
			Name:        "System Info Discovery",
			Version:     "1.0.0",
			Author:      "Rric00 Core Team",
			Description: "Validates telemetry on system reconnaissance.",
			Category:    "Discovery",
		},
		MitreAttack: MitreAttack{
			Tactic:      "TA0007 - Discovery",
			TechniqueID: "T1082",
			Matrix:      "Enterprise",
		},
		Requirements: Requirements{
			TargetOS:           []string{"linux"},
			Architectures:      []string{"x86_64", "aarch64"},
			PrivilegesRequired: "user",
			BinariesRequired:   []string{"uname"},
		},
		SafetyContract: SafetyContract{
			TimeoutSeconds:  30,
			Reversibility:   "full",
			ImpactLevel:     "low",
			RequiresNetwork: false,
		},
		Cleanup: Cleanup{
			Mandatory:   true,
			ActionType:  "in_situ",
			Description: "Zero out heap memory buffer and verify no residual files.",
		},
		EvidenceContract: EvidenceContract{
			ExpectedKeys:  []string{"kernel_version", "cpu_info"},
			SHA256Hashing: true,
		},
	}
}

func TestValidator_ValidManifest(t *testing.T) {
	m := validTestManifest()
	if err := Validate(m); err != nil {
		t.Fatalf("expected valid manifest to pass, got: %v", err)
	}
}

func TestValidator_TimeoutBounds(t *testing.T) {
	m := validTestManifest()

	// Lower bound failure: 4 seconds
	m.SafetyContract.TimeoutSeconds = 4
	if err := Validate(m); !errors.Is(err, ErrInvalidTimeout) {
		t.Fatalf("expected ErrInvalidTimeout for 4s, got: %v", err)
	}

	// Lower bound edge: 5 seconds (must pass)
	m.SafetyContract.TimeoutSeconds = 5
	if err := Validate(m); err != nil {
		t.Fatalf("expected 5s timeout to pass, got: %v", err)
	}

	// Upper bound failure: 301 seconds
	m.SafetyContract.TimeoutSeconds = 301
	if err := Validate(m); !errors.Is(err, ErrInvalidTimeout) {
		t.Fatalf("expected ErrInvalidTimeout for 301s, got: %v", err)
	}

	// Upper bound edge: 300 seconds (must pass)
	m.SafetyContract.TimeoutSeconds = 300
	if err := Validate(m); err != nil {
		t.Fatalf("expected 300s timeout to pass, got: %v", err)
	}
}

func TestValidator_ReversibilityAndImpact(t *testing.T) {
	m := validTestManifest()

	m.SafetyContract.Reversibility = "destructive"
	if err := Validate(m); !errors.Is(err, ErrInvalidReversibility) {
		t.Fatalf("expected ErrInvalidReversibility, got: %v", err)
	}

	m.SafetyContract.Reversibility = "read_only"
	m.SafetyContract.ImpactLevel = "critical"
	if err := Validate(m); !errors.Is(err, ErrInvalidImpactLevel) {
		t.Fatalf("expected ErrInvalidImpactLevel, got: %v", err)
	}
}

func TestValidator_MitreFormat(t *testing.T) {
	m := validTestManifest()

	// Invalid tactic
	m.MitreAttack.Tactic = "Discovery"
	if err := Validate(m); !errors.Is(err, ErrInvalidMitreTactic) {
		t.Fatalf("expected ErrInvalidMitreTactic, got: %v", err)
	}

	// Valid tactic formats
	m.MitreAttack.Tactic = "TA0007"
	if err := Validate(m); err != nil {
		t.Fatalf("expected valid tactic TA0007, got: %v", err)
	}

	// Invalid technique
	m.MitreAttack.TechniqueID = "1082"
	if err := Validate(m); !errors.Is(err, ErrInvalidMitreTechnique) {
		t.Fatalf("expected ErrInvalidMitreTechnique, got: %v", err)
	}

	// Valid subtechnique
	m.MitreAttack.TechniqueID = "T1059.001"
	if err := Validate(m); err != nil {
		t.Fatalf("expected valid subtechnique T1059.001, got: %v", err)
	}
}

func TestValidator_Requirements(t *testing.T) {
	m := validTestManifest()

	// Empty OS
	m.Requirements.TargetOS = []string{}
	if err := Validate(m); !errors.Is(err, ErrInvalidTargetOS) {
		t.Fatalf("expected ErrInvalidTargetOS for empty OS list, got: %v", err)
	}

	// Unsupported arch
	m.Requirements.TargetOS = []string{"linux"}
	m.Requirements.Architectures = []string{"mips"}
	if err := Validate(m); !errors.Is(err, ErrInvalidArchitecture) {
		t.Fatalf("expected ErrInvalidArchitecture for mips, got: %v", err)
	}

	// Invalid privileges
	m.Requirements.Architectures = []string{"x86_64"}
	m.Requirements.PrivilegesRequired = "admin"
	if err := Validate(m); !errors.Is(err, ErrInvalidPrivileges) {
		t.Fatalf("expected ErrInvalidPrivileges for admin, got: %v", err)
	}
}

func TestValidator_CleanupMandatory(t *testing.T) {
	m := validTestManifest()

	// Mandatory must be true (Zero-residual policy)
	m.Cleanup.Mandatory = false
	if err := Validate(m); !errors.Is(err, ErrCleanupNotMandatory) {
		t.Fatalf("expected ErrCleanupNotMandatory when cleanup.mandatory is false, got: %v", err)
	}

	m.Cleanup.Mandatory = true
	m.Cleanup.ActionType = "none"
	if err := Validate(m); !errors.Is(err, ErrInvalidCleanupAction) {
		t.Fatalf("expected ErrInvalidCleanupAction for 'none', got: %v", err)
	}
}

func TestValidator_EvidenceKeys(t *testing.T) {
	m := validTestManifest()

	m.EvidenceContract.ExpectedKeys = []string{}
	if err := Validate(m); !errors.Is(err, ErrMissingEvidenceKeys) {
		t.Fatalf("expected ErrMissingEvidenceKeys, got: %v", err)
	}
}

func TestValidateYAML_E2E(t *testing.T) {
	m, err := ValidateYAML([]byte(validSampleYAML))
	if err != nil {
		t.Fatalf("ValidateYAML failed on sample YAML: %v", err)
	}
	if m.Metadata.ID != "plugin-mitre-t1082-sysinfo" {
		t.Fatalf("unexpected plugin ID: %s", m.Metadata.ID)
	}
}

func TestValidator_V31DualTierAndDomainConstraints(t *testing.T) {
	m := validTestManifest()
	m.SchemaVersion = SchemaVersionV31
	m.Metadata.DomainFamily = "ad"
	m.Metadata.ExecutionLayer = "native_c_probe"
	m.SafetyContract.SafetyTier = "controlled_canary_rollback"
	m.SafetyContract.RequiresScopeFlag = ""

	if err := Validate(m); !errors.Is(err, ErrInvalidSafetyTier) {
		t.Fatalf("expected ErrInvalidSafetyTier when controlled_canary_rollback omits allow_controlled_mutation, got: %v", err)
	}

	m.SafetyContract.RequiresScopeFlag = "allow_controlled_mutation"
	if err := Validate(m); err != nil {
		t.Fatalf("expected valid v3.1 controlled_canary_rollback manifest to pass, got: %v", err)
	}

	m.Metadata.DomainFamily = "unknown_family"
	if err := Validate(m); !errors.Is(err, ErrInvalidDomainFamily) {
		t.Fatalf("expected ErrInvalidDomainFamily, got: %v", err)
	}

	m.Metadata.DomainFamily = "client"
	m.Metadata.ExecutionLayer = "remote_python"
	if err := Validate(m); !errors.Is(err, ErrInvalidExecutionLayer) {
		t.Fatalf("expected ErrInvalidExecutionLayer, got: %v", err)
	}
}
