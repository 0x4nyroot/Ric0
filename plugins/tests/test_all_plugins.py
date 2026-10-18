import importlib.util
import json
import os
import sys

import pytest

# Ensure SDK is in path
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
        "params": {"command": "echo 'Rico MITRE Execution Test'"},
    },
    {
        "mitre_id": "T1053.003",
        "name": "cron",
        "path": "plugins/execution/t1053_003_cron/plugin.py",
        "class_name": "CronScheduledTaskValidation",
        "params": {"schedule": "* * * * *", "command": "echo 'Rico Cron Test'"},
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
    """Dynamically load plugin class without namespace collisions."""
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"rico_plugin_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None, f"Failed creating spec for {abs_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    cls = getattr(mod, class_name)
    return cls


@pytest.mark.parametrize("meta", PLUGINS_METADATA, ids=[m["mitre_id"] for m in PLUGINS_METADATA])
def test_plugin_full_lifecycle_and_zero_residue(meta):
    """
    Parametrized test executing each MITRE ATT&CK validation plugin through
    its full lifecycle, enforcing:
    1. Pre-check passing or gracefully failing
    2. Uniform JSON ValidationResult schema
    3. Mandatory Idempotent cleanup_success == True
    4. Zero system residue detected
    5. Evidence artifacts presence with SHA-256 integrity
    """
    cls = load_plugin_class(meta["path"], meta["class_name"])
    plugin = cls(parameters=meta["params"])

    # 1. Verify pre_check
    can_run = plugin.pre_check()
    assert isinstance(can_run, bool)

    # 2. Execute safe run
    task_id = f"task-regression-{meta['name']}"
    raw_json = plugin.run_safe(task_id)
    assert raw_json is not None

    res = json.loads(raw_json)

    # 3. Verify uniform schema
    assert res["plugin_id"] == task_id
    assert "status" in res
    assert "duration_ms" in res
    assert "evidence" in res
    assert "telemetry" in res

    # 4. Enforce Zero-Residue and Mandatory Cleanup Contract
    mid = meta["mitre_id"]
    assert res["cleanup_success"] is True, f"Cleanup must succeed idempotently for {mid}"
    assert res["system_residue_detected"] is False, (
        f"Residue detected for {mid}: {res.get('degradation_report')}"
    )

    # 5. Verify evidence structure
    if res["status"] in (PluginStatus.SUCCESS, "SUCCESS"):
        assert len(res["evidence"]) > 0, f"Expected evidence artifacts for successful {mid}"
        for ev in res["evidence"]:
            assert "artifact_type" in ev
            assert "identifier" in ev
            assert "sha256" in ev
            assert len(ev["sha256"]) == 64  # Valid SHA-256 hex string


@pytest.mark.parametrize("meta", PLUGINS_METADATA, ids=[m["mitre_id"] for m in PLUGINS_METADATA])
def test_plugin_idempotent_back_to_back_execution(meta):
    """
    Verify that back-to-back sequential execution of the same plugin leaves
    no lingering artifacts that compromise the second run.
    """
    cls = load_plugin_class(meta["path"], meta["class_name"])

    # Cycle 1
    p1 = cls(parameters=meta["params"])
    res1 = json.loads(p1.run_safe(f"task-cycle1-{meta['name']}"))
    assert res1["cleanup_success"] is True

    # Cycle 2 immediately after
    p2 = cls(parameters=meta["params"])
    res2 = json.loads(p2.run_safe(f"task-cycle2-{meta['name']}"))
    assert res2["cleanup_success"] is True
    assert res2["system_residue_detected"] is False
    assert res2["status"] == res1["status"]
