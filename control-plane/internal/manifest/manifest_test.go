package manifest

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const validSampleYAML = `
schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1082-sysinfo"
  name: "System Information Discovery Validation"
  version: "1.2.0"
  author: "Rric00 Core Security Engineering"
  description: "EDR ve denetim loglarının sistem bilgi toplama komutlarını tespit edip etmediğini test eder."
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1082"
  subtechnique_id: null
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user"
  binaries_required:
    - "uname"
    - "cat"

safety_contract:
  timeout_seconds: 15
  reversibility: "full"
  impact_level: "low"
  requires_network: false

parameters:
  inspect_cpu_info:
    type: "boolean"
    default: true
    description: "/proc/cpuinfo dosyasının okunup okunmayacağı"
  inspect_os_release:
    type: "boolean"
    default: true
    description: "/etc/os-release dosyasının incelenip incelenmeyeceği"

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "Test salt-okunur (read-only) olduğundan geçici bellek tamponları sıfırlanır."

evidence_contract:
  expected_keys:
    - "kernel_version"
    - "distribution"
    - "cpu_model"
  sha256_hashing: true
`

func TestParseYAMLStrict_Valid(t *testing.T) {
	m, err := ParseYAMLStrict([]byte(validSampleYAML))
	if err != nil {
		t.Fatalf("ParseYAMLStrict failed on valid manifest: %v", err)
	}

	if m.SchemaVersion != "3.0" {
		t.Errorf("expected schema version 3.0, got %s", m.SchemaVersion)
	}
	if m.Metadata.ID != "plugin-mitre-t1082-sysinfo" {
		t.Errorf("expected id plugin-mitre-t1082-sysinfo, got %s", m.Metadata.ID)
	}
	if m.MitreAttack.TechniqueID != "T1082" {
		t.Errorf("expected technique T1082, got %s", m.MitreAttack.TechniqueID)
	}
	if len(m.Requirements.TargetOS) != 1 || m.Requirements.TargetOS[0] != "linux" {
		t.Errorf("expected target OS linux, got %v", m.Requirements.TargetOS)
	}
	if m.SafetyContract.TimeoutSeconds != 15 {
		t.Errorf("expected timeout 15, got %d", m.SafetyContract.TimeoutSeconds)
	}
	if !m.Cleanup.Mandatory {
		t.Errorf("expected mandatory cleanup")
	}
	if len(m.EvidenceContract.ExpectedKeys) != 3 {
		t.Errorf("expected 3 evidence keys, got %d", len(m.EvidenceContract.ExpectedKeys))
	}
}

func TestParseYAMLStrict_UnknownFieldRejected(t *testing.T) {
	invalidYAML := validSampleYAML + "\nunknown_field: \"should fail\"\n"

	_, err := ParseYAMLStrict([]byte(invalidYAML))
	if err == nil {
		t.Fatal("expected failure on unknown field, got nil error")
	}
	if !errors.Is(err, ErrInvalidManifest) && !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected unknown field rejection error, got: %v", err)
	}
}

func TestParseYAMLStrict_UnsupportedVersion(t *testing.T) {
	unsupportedYAML := strings.Replace(validSampleYAML, `schema_version: "3.0"`, `schema_version: "2.0"`, 1)

	_, err := ParseYAMLStrict([]byte(unsupportedYAML))
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got: %v", err)
	}
}

func TestRoundTrip_JSON(t *testing.T) {
	m, err := ParseYAMLStrict([]byte(validSampleYAML))
	if err != nil {
		t.Fatalf("initial parse failed: %v", err)
	}

	jsonData, err := m.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON failed: %v", err)
	}

	m2, err := FromJSON(jsonData)
	if err != nil {
		t.Fatalf("FromJSON failed: %v", err)
	}

	if m2.Metadata.ID != m.Metadata.ID {
		t.Fatalf("roundtrip mismatch: got %s, want %s", m2.Metadata.ID, m.Metadata.ID)
	}
	if m2.SafetyContract.TimeoutSeconds != m.SafetyContract.TimeoutSeconds {
		t.Fatalf("roundtrip timeout mismatch: got %d, want %d", m2.SafetyContract.TimeoutSeconds, m.SafetyContract.TimeoutSeconds)
	}
}

func TestJSONSchemaValidity(t *testing.T) {
	schemaBytes := GetManifestJSONSchema()
	var raw map[string]any
	if err := json.Unmarshal(schemaBytes, &raw); err != nil {
		t.Fatalf("PluginManifestJSONSchema is not valid JSON: %v", err)
	}

	if raw["title"] != "Rric00PluginManifest" {
		t.Fatalf("unexpected schema title: %v", raw["title"])
	}
}

func TestParseYAMLStrict_V31DualTierValid(t *testing.T) {
	v31YAML := `
schema_version: "3.1"
metadata:
  id: "plugin-weblogic-001-checkout_price_integrity"
  name: "Checkout Price and Discount Integrity Validation"
  version: "1.0.0"
  author: "Rric00 Security Lab"
  description: "Validates server-side authoritative price calculation across multi-step cart transitions."
  category: "Web Business Logic"
  domain_family: "weblogic"
  execution_layer: "native_c_probe"

mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  subtechnique_id: null
  matrix: "Enterprise"

requirements:
  target_os: ["linux"]
  architectures: ["x86_64"]
  privileges_required: "user"

safety_contract:
  timeout_seconds: 20
  reversibility: "full"
  impact_level: "low"
  requires_network: true
  safety_tier: "controlled_canary_rollback"
  requires_scope_flag: "allow_controlled_mutation"
  dry_run_supported: true

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "Cancels canary checkout order and verifies zero residue."

evidence_contract:
  expected_keys: ["target_path", "http_status", "verdict", "probe_id"]
  sha256_hashing: true
  fp_fn_calibrated: true
`
	m, err := ValidateYAML([]byte(v31YAML))
	if err != nil {
		t.Fatalf("ValidateYAML failed on v3.1 manifest: %v", err)
	}
	if m.SchemaVersion != "3.1" || m.Metadata.DomainFamily != "weblogic" || m.SafetyContract.SafetyTier != "controlled_canary_rollback" {
		t.Fatalf("unexpected v3.1 fields: %+v", m)
	}
}
