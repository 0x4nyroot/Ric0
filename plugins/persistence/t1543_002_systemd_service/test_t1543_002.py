import importlib.util
import json
import os
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1543_002_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
SystemdServicePersistence = mod.SystemdServicePersistence
CANARY_UNIT_CONTENT = mod.CANARY_UNIT_CONTENT


def test_t1543_002_full_lifecycle_and_zero_residue(tmp_path):
    unit_dir = str(tmp_path / "systemd")
    plugin = SystemdServicePersistence(
        parameters={
            "unit_dir": unit_dir,
            "unit_name": "rric00-test.service",
            "exec_daemon_reload": False,
        }
    )
    assert plugin.pre_check() is True

    out = plugin.run_safe("test-systemd-service")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    # Check evidence data
    data = res["evidence"][0]["data"]
    assert data["unit_creation_status"]["unit_created"] is True
    assert data["unit_creation_status"]["unit_name"] == "rric00-test.service"
    assert data["cleanup_verified"] is True

    # Strict Zero-Residue verification: file must not exist on disk
    target_path = os.path.join(unit_dir, "rric00-test.service")
    assert not os.path.exists(target_path)


def test_t1543_002_unprivileged_blocked_by_defense(tmp_path):
    ro_dir = tmp_path / "readonly_systemd"
    ro_dir.mkdir(mode=0o444)

    plugin = SystemdServicePersistence(
        parameters={
            "unit_dir": str(ro_dir),
            "unit_name": "rric00-denied.service",
            "exec_daemon_reload": False,
        }
    )
    # If unprivileged user cannot write to directory
    if os.geteuid() != 0:
        out = plugin.run_safe("test-systemd-denied")
        res = json.loads(out)
        assert res["status"] in (PluginStatus.BLOCKED_BY_DEFENSE, PluginStatus.FAILED)
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False


def test_t1543_002_rollback_hook_on_exception(tmp_path):
    unit_dir = str(tmp_path / "crash_systemd")
    target_path = os.path.join(unit_dir, "rric00-crash.service")

    plugin = SystemdServicePersistence(
        parameters={
            "unit_dir": unit_dir,
            "unit_name": "rric00-crash.service",
            "exec_daemon_reload": False,
        }
    )

    def crashing_execute():
        # Pre-register rollback hook with coordinator
        plugin.cleanup_coordinator.register_hook(
            plugin._in_situ_rollback, name="systemd_unit_rollback"
        )
        os.makedirs(unit_dir, exist_ok=True)
        with open(target_path, "w") as f:
            f.write(CANARY_UNIT_CONTENT)
        assert os.path.exists(target_path)
        raise RuntimeError("Simulated crash during service registration")

    plugin.execute = crashing_execute
    out = plugin.run_safe("test-systemd-crash")
    res = json.loads(out)

    assert res["status"] == PluginStatus.ERROR
    assert "Simulated crash" in res["message"]
    assert res["cleanup_success"] is True
    # Verify rollback hook removed the file despite exception
    assert not os.path.exists(target_path)


def test_t1543_002_idempotent_double_execution(tmp_path):
    unit_dir = str(tmp_path / "idempotent_systemd")
    plugin1 = SystemdServicePersistence(
        parameters={
            "unit_dir": unit_dir,
            "unit_name": "rric00-idem.service",
            "exec_daemon_reload": False,
        }
    )
    res1 = json.loads(plugin1.run_safe("test-systemd-run1"))
    assert res1["status"] == PluginStatus.SUCCESS

    plugin2 = SystemdServicePersistence(
        parameters={
            "unit_dir": unit_dir,
            "unit_name": "rric00-idem.service",
            "exec_daemon_reload": False,
        }
    )
    res2 = json.loads(plugin2.run_safe("test-systemd-run2"))
    assert res2["status"] == PluginStatus.SUCCESS
    assert not os.path.exists(os.path.join(unit_dir, "rric00-idem.service"))
