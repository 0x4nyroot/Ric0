"""
Unit tests for validate_plugin_manifest.py strict schema validator.
Asserts that validator detects hallucinated fields, unsupported versions,
missing mandatory blocks, and disallowed Python SDK calls.
"""

import os
import subprocess
import sys
import tempfile
import yaml
import pytest

SCRIPT_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../scripts/validate_plugin_manifest.py")
)
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
PLUGINS_DIR = os.path.join(REPO_ROOT, "plugins")


def run_validator(target_path: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, SCRIPT_PATH, target_path],
        capture_output=True,
        text=True,
    )


class TestValidatePluginManifest:
    def test_all_69_plugins_pass_strict_validation(self):
        """Verify that all 69 existing catalog plugins pass strict validation."""
        res = run_validator(PLUGINS_DIR)
        assert res.returncode == 0, f"Validator failed on catalog: {res.stderr}\n{res.stdout}"
        assert "Passed: 69/69" in res.stdout
        assert "All 69 plugins strictly conform" in res.stdout

    def test_validator_rejects_hallucinated_root_fields(self):
        """Verify that hallucinated field 'telemetry_expectations' is detected and rejected."""
        valid_yaml = {
            "schema_version": "3.0",
            "metadata": {
                "id": "test-plugin",
                "name": "Test",
                "version": "1.0.0",
                "author": "Tester",
                "description": "Test plugin",
                "category": "discovery",
            },
            "mitre_attack": {
                "tactic": "Discovery",
                "technique_id": "T1082",
                "matrix": "enterprise",
            },
            "requirements": {
                "target_os": ["linux"],
                "architectures": ["x86_64"],
                "privileges_required": "user",
            },
            "safety_contract": {
                "timeout_seconds": 10,
                "reversibility": "fully_reversible",
                "impact_level": "low",
                "requires_network": False,
            },
            "cleanup": {
                "mandatory": True,
                "action_type": "command",
                "description": "Clean up",
            },
            "evidence_contract": {
                "expected_keys": ["status"],
                "sha256_hashing": True,
            },
            # Hallucinated field
            "telemetry_expectations": {
                "siem_events": [4688],
            },
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = os.path.join(tmpdir, "plugin.yaml")
            with open(manifest_path, "w", encoding="utf-8") as f:
                yaml.dump(valid_yaml, f)

            res = run_validator(manifest_path)
            assert res.returncode != 0
            assert "telemetry_expectations" in res.stdout
            assert "hallucinated fields" in res.stdout

    def test_validator_rejects_unsupported_schema_version(self):
        """Verify that non-3.0 schema versions are rejected."""
        invalid_version_yaml = {
            "schema_version": "2.0",
            "metadata": {"id": "x", "name": "x", "version": "1", "description": "x"},
            "mitre_attack": {"tactic": "x", "technique_id": "T1", "matrix": "enterprise"},
            "requirements": {"target_os": ["linux"], "architectures": ["x86_64"], "privileges_required": "user"},
            "safety_contract": {"timeout_seconds": 5, "reversibility": "none", "impact_level": "low"},
            "cleanup": {"mandatory": True, "action_type": "none", "description": "none"},
            "evidence_contract": {"expected_keys": ["k"], "sha256_hashing": True},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = os.path.join(tmpdir, "plugin.yaml")
            with open(manifest_path, "w", encoding="utf-8") as f:
                yaml.dump(invalid_version_yaml, f)

            res = run_validator(manifest_path)
            assert res.returncode != 0
            assert "Unsupported schema_version" in res.stdout

    def test_validator_detects_forbidden_python_calls(self):
        """Verify that hallucinated Python calls like 'register_file' are flagged."""
        py_bad_code = """
import os
from rico_validation_sdk import SecurityValidationPlugin, PluginStatus

class BadPlugin(SecurityValidationPlugin):
    def pre_check(self): return True
    def execute(self):
        self.register_file("/tmp/evil.tmp")  # Hallucinated call!
        return PluginStatus.SUCCESS
    def gather_evidence(self): return []
    def cleanup(self): return True
    def verify_zero_residue(self): return True
"""
        valid_yaml = {
            "schema_version": "3.0",
            "metadata": {
                "id": "bad-plugin",
                "name": "Bad",
                "version": "1.0.0",
                "author": "Tester",
                "description": "Bad plugin",
                "category": "discovery",
            },
            "mitre_attack": {"tactic": "Discovery", "technique_id": "T1082", "matrix": "enterprise"},
            "requirements": {"target_os": ["linux"], "architectures": ["x86_64"], "privileges_required": "user"},
            "safety_contract": {"timeout_seconds": 10, "reversibility": "fully_reversible", "impact_level": "low", "requires_network": False},
            "cleanup": {"mandatory": True, "action_type": "command", "description": "Clean up"},
            "evidence_contract": {"expected_keys": ["status"], "sha256_hashing": True},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            yaml_path = os.path.join(tmpdir, "plugin.yaml")
            py_path = os.path.join(tmpdir, "plugin.py")

            with open(yaml_path, "w", encoding="utf-8") as f:
                yaml.dump(valid_yaml, f)
            with open(py_path, "w", encoding="utf-8") as f:
                f.write(py_bad_code)

            res = run_validator(yaml_path)
            assert res.returncode != 0
            assert "register_file" in res.stdout
            assert "Disallowed hallucinated API call" in res.stdout


if __name__ == "__main__":
    pytest.main(["-v", __file__])
