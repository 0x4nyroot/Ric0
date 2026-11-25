package manifest

// PluginManifestJSONSchema provides the standard JSON Schema specification for Rric00 plugin manifests (v3.0 and v3.1).
const PluginManifestJSONSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Rric00PluginManifest",
  "type": "object",
  "required": [
    "schema_version",
    "metadata",
    "mitre_attack",
    "requirements",
    "safety_contract",
    "cleanup",
    "evidence_contract"
  ],
  "properties": {
    "schema_version": {
      "type": "string",
      "enum": ["3.0", "3.1"]
    },
    "metadata": {
      "type": "object",
      "required": ["id", "name", "version", "author", "description", "category"],
      "properties": {
        "id": { "type": "string", "pattern": "^plugin-[a-z0-9-_]+$" },
        "name": { "type": "string", "minLength": 3 },
        "version": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$" },
        "author": { "type": "string", "minLength": 2 },
        "description": { "type": "string", "minLength": 10 },
        "category": { "type": "string" },
        "domain_family": { "type": "string", "enum": ["weblogic", "ad", "net", "cloud", "k8s", "cicd", "client", "proto"] },
        "execution_layer": { "type": "string", "enum": ["native_c_probe", "cp_dag_playbook", "cp_dom_sidecar"] }
      },
      "additionalProperties": false
    },
    "mitre_attack": {
      "type": "object",
      "required": ["tactic", "technique_id", "matrix"],
      "properties": {
        "tactic": { "type": "string", "pattern": "^TA[0-9]{4}" },
        "technique_id": { "type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$" },
        "subtechnique_id": { "type": ["string", "null"] },
        "matrix": { "type": "string", "enum": ["Enterprise", "Mobile", "ICS"] }
      },
      "additionalProperties": false
    },
    "requirements": {
      "type": "object",
      "required": ["target_os", "architectures", "privileges_required"],
      "properties": {
        "target_os": {
          "type": "array",
          "items": { "type": "string", "enum": ["linux", "windows", "darwin"] },
          "minItems": 1
        },
        "architectures": {
          "type": "array",
          "items": { "type": "string", "enum": ["x86_64", "aarch64", "armv7l"] },
          "minItems": 1
        },
        "privileges_required": {
          "type": "string",
          "enum": ["user", "root", "system"]
        },
        "binaries_required": {
          "type": "array",
          "items": { "type": "string" }
        }
      },
      "additionalProperties": false
    },
    "safety_contract": {
      "type": "object",
      "required": ["timeout_seconds", "reversibility", "impact_level", "requires_network"],
      "properties": {
        "timeout_seconds": { "type": "integer", "minimum": 5, "maximum": 300 },
        "reversibility": { "type": "string", "enum": ["full", "partial", "read_only"] },
        "impact_level": { "type": "string", "enum": ["low", "medium", "high"] },
        "requires_network": { "type": "boolean" },
        "safety_tier": { "type": "string", "enum": ["safe_readonly", "controlled_canary_rollback"] },
        "requires_scope_flag": { "type": "string", "enum": ["", "allow_controlled_mutation"] },
        "dry_run_supported": { "type": "boolean" }
      },
      "additionalProperties": false
    },
    "parameters": {
      "type": "object",
      "additionalProperties": {
        "type": "object",
        "required": ["type", "description"],
        "properties": {
          "type": { "type": "string", "enum": ["string", "boolean", "integer", "array"] },
          "default": {},
          "description": { "type": "string" }
        },
        "additionalProperties": false
      }
    },
    "cleanup": {
      "type": "object",
      "required": ["mandatory", "action_type", "description"],
      "properties": {
        "mandatory": { "type": "boolean", "const": true },
        "action_type": { "type": "string", "enum": ["in_situ", "scripted", "reboot"] },
        "description": { "type": "string", "minLength": 5 },
        "cleanup_commands": {
          "type": "array",
          "items": { "type": "string" }
        }
      },
      "additionalProperties": false
    },
    "evidence_contract": {
      "type": "object",
      "required": ["expected_keys", "sha256_hashing"],
      "properties": {
        "expected_keys": {
          "type": "array",
          "items": { "type": "string" },
          "minItems": 1
        },
        "sha256_hashing": { "type": "boolean" },
        "fp_fn_calibrated": { "type": "boolean" }
      },
      "additionalProperties": false
    }
  },
  "additionalProperties": false
}`

// GetManifestJSONSchema returns the raw byte slice of the JSON Schema.
func GetManifestJSONSchema() []byte {
	return []byte(PluginManifestJSONSchema)
}
