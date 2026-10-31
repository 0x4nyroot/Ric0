"""
Unit tests for scaffold_plugin.py CLI generator.
Verifies directory structures, AST syntax validity, and schema version 3.0 adherence.
"""

import ast
import os
import subprocess
import sys
import tempfile
import yaml
import pytest

SCRIPT_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../scripts/scaffold_plugin.py")
)


def test_scaffold_plugin_creates_valid_structure():
    with tempfile.TemporaryDirectory() as tmpdir:
        cmd = [
            sys.executable,
            SCRIPT_PATH,
            "--id", "t1057_process_test",
            "--tactic", "discovery",
            "--technique-id", "T1057",
            "--name", "Process Discovery Unit Test Probe",
            "--description", "Automated scaffold test for MITRE T1057",
            "--output-dir", tmpdir,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        assert res.returncode == 0, f"scaffold_plugin.py failed: {res.stderr}"

        expected_dir = os.path.join(tmpdir, "discovery", "t1057_process_test")
        assert os.path.isdir(expected_dir)

        py_file = os.path.join(expected_dir, "plugin.py")
        yaml_file = os.path.join(expected_dir, "plugin.yaml")

        assert os.path.isfile(py_file)
        assert os.path.isfile(yaml_file)

        # 1. Verify Python AST parsing
        with open(py_file, "r", encoding="utf-8") as f:
            py_code = f.read()

        parsed_ast = ast.parse(py_code)
        assert parsed_ast is not None

        # Verify forbidden hallucinated calls are absent
        assert "register_file" not in py_code
        assert "register_command" not in py_code

        # Verify 5 mandatory lifecycle methods are defined in class
        method_names = [
            node.name
            for node in ast.walk(parsed_ast)
            if isinstance(node, ast.FunctionDef)
        ]
        assert "pre_check" in method_names
        assert "execute" in method_names
        assert "gather_evidence" in method_names
        assert "cleanup" in method_names
        assert "verify_zero_residue" in method_names

        # 2. Verify YAML Schema Version 3.0
        with open(yaml_file, "r", encoding="utf-8") as f:
            manifest_data = yaml.safe_load(f)

        assert manifest_data["schema_version"] == "3.0"
        assert "metadata" in manifest_data
        assert manifest_data["metadata"]["id"] == "plugin-mitre-t1057-process-test"
        assert "mitre_attack" in manifest_data
        assert manifest_data["mitre_attack"]["technique_id"] == "T1057"
        assert "requirements" in manifest_data
        assert "safety_contract" in manifest_data
        assert "cleanup" in manifest_data
        assert manifest_data["cleanup"]["mandatory"] is True
        assert "evidence_contract" in manifest_data
        assert manifest_data["evidence_contract"]["sha256_hashing"] is True

        # Ensure no hallucinated fields in manifest
        assert "telemetry_expectations" not in manifest_data
        assert "agent_hooks" not in manifest_data


if __name__ == "__main__":
    pytest.main(["-v", __file__])
