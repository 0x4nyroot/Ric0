import importlib.util
import json
import os
from unittest.mock import MagicMock, patch

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1053_005_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
ScheduledTaskPersistence = mod.ScheduledTaskPersistence


def test_t1053_005_simulated_full_lifecycle_and_zero_residue():
    plugin = ScheduledTaskPersistence(
        parameters={
            "task_name": "Rric00TestTask",
            "task_run": "cmd.exe /c exit 0",
            "simulate_on_linux": True,
        }
    )
    assert plugin.pre_check() is True

    out = plugin.run_safe("test-scheduled-task")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    evidence = res["evidence"][0]["data"]
    assert evidence["task_name"] == "Rric00TestTask"
    assert evidence["task_created"] is True
    assert evidence["rollback_verified"] is True
    assert evidence["zero_residue"] is True
    assert len(evidence["task_command_sha256"]) == 64

    # Direct zero residue verification
    assert plugin.verify_zero_residue() is True


def test_t1053_005_rollback_on_exception():
    plugin = ScheduledTaskPersistence(
        parameters={
            "task_name": "Rric00CrashTask",
            "simulate_on_linux": True,
        }
    )

    def crashing_execute():
        plugin.cleanup_coordinator.register_hook(
            plugin._in_situ_rollback, name="scheduled_task_rollback"
        )
        plugin._simulated_tasks[plugin.task_name] = plugin.task_run
        raise RuntimeError("Simulated failure during schtasks registration")

    plugin.execute = crashing_execute
    out = plugin.run_safe("test-task-crash")
    res = json.loads(out)

    assert res["status"] == PluginStatus.ERROR
    assert "Simulated failure" in res["message"]
    assert res["cleanup_success"] is True
    assert plugin.verify_zero_residue() is True


def test_t1053_005_windows_mock_schtasks():
    def mock_run(cmd, *args, **kwargs):
        mock_res = MagicMock()
        if "/create" in cmd:
            mock_res.returncode = 0
            mock_res.stdout = "SUCCESS: The scheduled task was successfully created."
            mock_res.stderr = ""
        elif "/delete" in cmd:
            mock_res.returncode = 0
            mock_res.stdout = "SUCCESS: The scheduled task was successfully deleted."
            mock_res.stderr = ""
        elif "/query" in cmd:
            # Task deleted, returns error
            mock_res.returncode = 1
            mock_res.stdout = ""
            mock_res.stderr = "ERROR: The system cannot find the file specified."
        else:
            mock_res.returncode = 0
        return mock_res

    schtasks_exe = "C:\\Windows\\System32\\schtasks.exe"
    with (
        patch("subprocess.run", side_effect=mock_run),
        patch("platform.system", return_value="Windows"),
        patch("shutil.which", return_value=schtasks_exe),
    ):
        plugin = ScheduledTaskPersistence(
            parameters={
                "task_name": "Rric00MockTask",
                "simulate_on_linux": False,
            }
        )
        assert plugin.pre_check() is True

        out = plugin.run_safe("test-mock-windows-task")
        res = json.loads(out)

        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False
        assert plugin.verify_zero_residue() is True


def test_t1053_005_access_denied_blocked_by_defense():
    def mock_run_denied(cmd, *args, **kwargs):
        mock_res = MagicMock()
        if "/create" in cmd:
            mock_res.returncode = 1
            mock_res.stdout = ""
            mock_res.stderr = "ERROR: Access is denied."
        elif "/query" in cmd:
            mock_res.returncode = 1
        else:
            mock_res.returncode = 0
        return mock_res

    schtasks_exe = "C:\\Windows\\System32\\schtasks.exe"
    with (
        patch("subprocess.run", side_effect=mock_run_denied),
        patch("platform.system", return_value="Windows"),
        patch("shutil.which", return_value=schtasks_exe),
    ):
        plugin = ScheduledTaskPersistence(
            parameters={
                "task_name": "Rric00BlockedTask",
                "simulate_on_linux": False,
            }
        )
        out = plugin.run_safe("test-mock-blocked-task")
        res = json.loads(out)

        assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False


def test_t1053_005_idempotent_double_execution():
    plugin1 = ScheduledTaskPersistence(
        parameters={"task_name": "Rric00IdemTask", "simulate_on_linux": True}
    )
    res1 = json.loads(plugin1.run_safe("test-task-run1"))
    assert res1["status"] == PluginStatus.SUCCESS

    plugin2 = ScheduledTaskPersistence(
        parameters={"task_name": "Rric00IdemTask", "simulate_on_linux": True}
    )
    res2 = json.loads(plugin2.run_safe("test-task-run2"))
    assert res2["status"] == PluginStatus.SUCCESS
    assert plugin2.verify_zero_residue() is True
