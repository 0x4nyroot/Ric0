import json
import os
import subprocess
import sys
import pytest

# Ensure SDK is in path
SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../plugins/sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from rico_validation_sdk.base import PluginStatus

SCAFFOLD_SCRIPT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "../rric00-plugin-developer/scripts/scaffold_plugin.py",
    )
)
VALIDATOR_SCRIPT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "../rric00-plugin-developer/scripts/validate_plugin_manifest.py",
    )
)


@pytest.fixture
def simulated_ai_plugin(tmp_path):
    """
    Simulates an AI model (Antigravity / Gemini / Claude) authoring a new
    safe validation plugin using the rric00-plugin-developer skill tools.
    """
    plugin_id = "t1082_ai_canary"
    tactic = "discovery"
    technique_id = "T1082"
    plugin_name = "System Information AI Canary"
    description = "AI-generated safe canary probe for system information discovery"

    # Step 1: Execute scaffold_plugin.py tool
    cmd = [
        sys.executable,
        SCAFFOLD_SCRIPT,
        "--id", plugin_id,
        "--tactic", tactic,
        "--technique-id", technique_id,
        "--name", plugin_name,
        "--description", description,
        "--output-dir", str(tmp_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"scaffold_plugin failed: {res.stderr}\nOutput: {res.stdout}"

    plugin_dir = tmp_path / tactic / plugin_id
    yaml_path = plugin_dir / "plugin.yaml"
    py_path = plugin_dir / "plugin.py"

    assert yaml_path.is_file(), f"plugin.yaml not created at {yaml_path}"
    assert py_path.is_file(), f"plugin.py not created at {py_path}"

    # Step 2: Validate against strict Schema Version 3.0 rules using validate_plugin_manifest.py
    val_cmd = [
        sys.executable,
        VALIDATOR_SCRIPT,
        str(plugin_dir),
    ]
    val_res = subprocess.run(val_cmd, capture_output=True, text=True)
    assert val_res.returncode == 0, f"Validation failed: {val_res.stderr}\nOutput: {val_res.stdout}"

    return {
        "dir": str(plugin_dir),
        "yaml": str(yaml_path),
        "py": str(py_path),
        "plugin_id": plugin_id,
        "mitre_id": technique_id,
    }


def test_ai_agent_scaffold_and_strict_manifest_validation(simulated_ai_plugin):
    """Verify that an AI-generated plugin passes strict schema validation without hallucinations."""
    yaml_path = simulated_ai_plugin["yaml"]
    py_path = simulated_ai_plugin["py"]

    with open(yaml_path, "r", encoding="utf-8") as f:
        manifest_text = f.read()

    # Assert no hallucinated fields
    assert "schema_version: '3.0'" in manifest_text or 'schema_version: "3.0"' in manifest_text
    assert "telemetry_expectations" not in manifest_text
    assert "agent_hooks" not in manifest_text
    assert "execution_strategy" not in manifest_text

    with open(py_path, "r", encoding="utf-8") as f:
        py_text = f.read()

    # Assert all 5 lifecycle methods are present
    assert "def pre_check(" in py_text
    assert "def execute(" in py_text
    assert "def gather_evidence(" in py_text
    assert "def cleanup(" in py_text
    assert "def verify_zero_residue(" in py_text

    # Assert zero forbidden hallucinated calls
    assert "register_file(" not in py_text
    assert "register_command(" not in py_text
