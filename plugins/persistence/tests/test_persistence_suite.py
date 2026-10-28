import importlib.util
import json
import os
import sys

from rico_validation_sdk import PluginStatus

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))


def load_plugin(rel_path: str, class_name: str):
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"test_persist_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, class_name)


def test_t1543_002_suite_lifecycle_and_zero_residue(tmp_path):
    path = "plugins/persistence/t1543_002_systemd_service/plugin.py"
    cls = load_plugin(path, "SystemdServicePersistence")
    unit_dir = str(tmp_path / "systemd_suite")
    plugin = cls(
        parameters={
            "unit_dir": unit_dir,
            "unit_name": "rric00-suite.service",
            "exec_daemon_reload": False,
        }
    )
    out = plugin.run_safe("test-systemd-suite")
    res = json.loads(out)
    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert not os.path.exists(os.path.join(unit_dir, "rric00-suite.service"))


def test_t1547_001_suite_lifecycle_and_zero_residue():
    path = "plugins/persistence/t1547_001_registry_run/plugin.py"
    cls = load_plugin(path, "RegistryRunPersistence")
    plugin = cls(
        parameters={
            "value_name": "Rric00SuiteCanary",
            "simulate_on_linux": True,
        }
    )
    out = plugin.run_safe("test-registry-suite")
    res = json.loads(out)
    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert plugin.verify_zero_residue() is True


def test_t1053_005_suite_lifecycle_and_zero_residue():
    path = "plugins/persistence/t1053_005_scheduled_task/plugin.py"
    cls = load_plugin(path, "ScheduledTaskPersistence")
    plugin = cls(
        parameters={
            "task_name": "Rric00SuiteTask",
            "simulate_on_linux": True,
        }
    )
    out = plugin.run_safe("test-scheduled-task-suite")
    res = json.loads(out)
    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert plugin.verify_zero_residue() is True


