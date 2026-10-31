import importlib.util
import json
import os
import subprocess
import sys
import pytest

# Ensure SDK is in path
SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../plugins/sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from rico_validation_sdk.base import PluginStatus, SecurityValidationPlugin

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


def load_plugin_from_file(py_path: str):
    """Dynamically load the scaffolded plugin class inheriting from SecurityValidationPlugin."""
    module_name = "simulated_plugin_module"
    spec = importlib.util.spec_from_file_location(module_name, py_path)
    assert spec is not None and spec.loader is not None, f"Failed creating spec for {py_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)

    for attr in dir(mod):
        val = getattr(mod, attr)
        if isinstance(val, type) and issubclass(val, SecurityValidationPlugin) and val is not SecurityValidationPlugin:
            return val
    raise ValueError(f"No SecurityValidationPlugin subclass found in {py_path}")


def test_ai_generated_plugin_passes_2_cycle_idempotency(simulated_ai_plugin):
    """
    Execute the AI-generated plugin through 2 back-to-back sequential cycles,
    enforcing double-cycle idempotency, mandatory cleanup success,
    zero system residue, and cryptographic evidence fidelity.
    """
    py_path = simulated_ai_plugin["py"]
    plugin_cls = load_plugin_from_file(py_path)

    # 1. Cycle 1 Execution
    p1 = plugin_cls()
    assert p1.pre_check() is True, "Pre-check must pass on supported OS"

    res1_raw = p1.run_safe("task-ai-sim-cycle1")
    assert res1_raw is not None
    res1 = json.loads(res1_raw)

    assert res1["status"] in (PluginStatus.SUCCESS, "SUCCESS"), f"Cycle 1 failed: {res1.get('message')}"
    assert res1["cleanup_success"] is True, "Cycle 1 cleanup must succeed"
    assert res1["system_residue_detected"] is False, "Zero system residue must be verified in Cycle 1"
    assert len(res1["evidence"]) > 0, "Cycle 1 must capture evidence"
    for ev in res1["evidence"]:
        assert len(ev["sha256"]) == 64, f"Invalid SHA-256 digest: {ev.get('sha256')}"

    # 2. Cycle 2 Immediately After (Idempotency and Zero-Residue Check)
    p2 = plugin_cls()
    assert p2.pre_check() is True, "Pre-check must pass in Cycle 2"

    res2_raw = p2.run_safe("task-ai-sim-cycle2")
    assert res2_raw is not None
    res2 = json.loads(res2_raw)

    assert res2["status"] == res1["status"], "Cycle 2 status must match Cycle 1"
    assert res2["cleanup_success"] is True, "Cycle 2 cleanup must succeed"
    assert res2["system_residue_detected"] is False, "Zero system residue must be verified in Cycle 2"
    assert len(res2["evidence"]) > 0, "Cycle 2 must capture evidence"

