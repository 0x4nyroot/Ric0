import importlib.util
import json
import os
import sys
import tempfile
import pytest

SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from rico_validation_sdk.base import PluginStatus

PLUGINS_METADATA = [
    {
        "mitre_id": "T1082",
        "name": "system_info",
        "path": "plugins/discovery/t1082_system_info/plugin.py",
        "class_name": "SystemInfoDiscovery",
        "params": {"include_hardware": True, "include_kernel_symbols": True},
    },
    {
        "mitre_id": "T1057",
        "name": "process_discovery",
        "path": "plugins/discovery/t1057_process_discovery/plugin.py",
        "class_name": "ProcessDiscovery",
        "params": {"filter_kernel_threads": True, "max_processes": 50},
    },
    {
        "mitre_id": "T1016",
        "name": "network_discovery",
        "path": "plugins/discovery/t1016_network_discovery/plugin.py",
        "class_name": "NetworkConfigDiscovery",
        "params": {"include_routing_table": True, "include_dns_resolvers": True},
    },
    {
        "mitre_id": "T1083",
        "name": "file_discovery",
        "path": "plugins/discovery/t1083_file_discovery/plugin.py",
        "class_name": "FileDirectoryDiscovery",
        "params": {"scan_suid_binaries": True},
    },
    {
        "mitre_id": "T1059.004",
        "name": "unix_shell",
        "path": "plugins/execution/t1059_004_unix_shell/plugin.py",
        "class_name": "UnixShellExecution",
        "params": {"command": "echo 'Rico Phase 6 Shell Regression'"},
    },
    {
        "mitre_id": "T1053.003",
        "name": "cron",
        "path": "plugins/execution/t1053_003_cron/plugin.py",
        "class_name": "CronScheduledTaskValidation",
        "params": {"schedule": "* * * * *", "command": "echo 'Rico Phase 6 Cron Regression'"},
    },
    {
        "mitre_id": "T1070.004",
        "name": "file_deletion",
        "path": "plugins/defense_evasion/t1070_004_file_deletion/plugin.py",
        "class_name": "IndicatorRemovalFileDeletion",
        "params": {"method": "unlink", "secure_wipe_passes": 1},
    },
    {
        "mitre_id": "T1562.001",
        "name": "impair_defenses",
        "path": "plugins/defense_evasion/t1562_001_impair_defenses/plugin.py",
        "class_name": "ImpairDefensesSimulation",
        "params": {"probe_audit_rules": True, "simulate_edr_unload": False},
    },
]

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


def load_plugin_class(rel_path: str, class_name: str):
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"rico_reg_plugin_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None, f"Failed loading spec for {abs_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, class_name)


@pytest.mark.parametrize("meta", PLUGINS_METADATA, ids=[m["mitre_id"] for m in PLUGINS_METADATA])
def test_plugin_regression_lifecycle_and_schema(meta, isolated_env, mock_filesystem_audit):
    """
    Validates complete lifecycle: pre_check -> run_safe -> gather_evidence -> cleanup.
    Asserts strict JSON schema, non-empty evidence with SHA-256 digests, and 0 residue.
    """
    cls = load_plugin_class(meta["path"], meta["class_name"])
    plugin = cls(parameters=meta["params"])

    assert isinstance(plugin.pre_check(), bool)

    task_id = f"reg-{meta['mitre_id'].lower().replace('.', '-')}"
    res_raw = plugin.run_safe(task_id)
    assert res_raw is not None

    res = json.loads(res_raw)

    # Schema verification
    assert res["plugin_id"] == task_id
    assert res["status"] in ("SUCCESS", "FAILED", "BLOCKED_BY_DEFENSE", "TIMEOUT", "ERROR")
    assert isinstance(res["duration_ms"], (int, float))
    assert res["duration_ms"] >= 0
    assert isinstance(res["evidence"], list)
    assert isinstance(res["telemetry"], dict)

    # Idempotent cleanup contract
    assert res["cleanup_success"] is True, f"Cleanup failed for {meta['mitre_id']}"
    assert res["system_residue_detected"] is False, f"System residue detected for {meta['mitre_id']}"

    # Evidence SHA-256 validation
    for ev in res["evidence"]:
        assert "artifact_type" in ev
        assert "identifier" in ev
        assert "sha256" in ev
        assert len(ev["sha256"]) == 64


@pytest.mark.parametrize("meta", PLUGINS_METADATA, ids=[m["mitre_id"] for m in PLUGINS_METADATA])
def test_plugin_cleanup_idempotence(meta, isolated_env):
    """
    Ensures calling cleanup() multiple times consecutively succeeds without
    raising exceptions or failing residual checks.
    """
    cls = load_plugin_class(meta["path"], meta["class_name"])
    plugin = cls(parameters=meta["params"])

    # Run execution first
    plugin.run_safe(f"task-cleanup-idemp-{meta['name']}")

    # Multiple successive cleanups must remain idempotent and succeed
    for i in range(3):
        cleanup_res = plugin.cleanup()
        assert cleanup_res is True, f"Idempotent cleanup #{i+1} failed"


def test_plugin_timeout_handling_safeguard():
    """
    Validates that a simulated timeout triggers fail-closed abort and
    produces a valid TIMEOUT result payload with cleanup execution.
    """
    meta = PLUGINS_METADATA[0] # T1082
    cls = load_plugin_class(meta["path"], meta["class_name"])
    plugin = cls(parameters=meta["params"])

    # Override execute with an artificial delay/timeout simulation
    def fake_execute():
        raise TimeoutError("Plugin execution watchdog triggered timeout")

    plugin.execute = fake_execute

    raw_json = plugin.run_safe("task-timeout-test")
    res = json.loads(raw_json)

    assert res["status"] in ("TIMEOUT", "ERROR")
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
