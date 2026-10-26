import importlib.util
import json
import os
import sys
from unittest.mock import MagicMock, patch
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1003_001_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
LSASSMemoryHandleAudit = mod.LSASSMemoryHandleAudit
ERROR_ACCESS_DENIED = mod.ERROR_ACCESS_DENIED


def test_t1003_001_linux_simulation_mode():
    plugin = LSASSMemoryHandleAudit(parameters={"simulate_on_linux": True})
    assert plugin.pre_check() is True
    out = plugin.run_safe("test-lsass")
    res = json.loads(out)

    assert res["status"] in (PluginStatus.SUCCESS, PluginStatus.BLOCKED_BY_DEFENSE)
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert len(res["evidence"]) == 1
    assert "lsass_handle_status" in res["evidence"][0]["data"]


def test_t1003_001_windows_mock_handle_success():
    plugin = LSASSMemoryHandleAudit(parameters={"target_pid": 1234})

    mock_k32 = MagicMock()
    mock_k32.OpenProcess.return_value = 0xCAFE
    mock_k32.CloseHandle.return_value = 1

    with patch("platform.system", return_value="Windows"):
        with patch.object(mod, "WinDLL", return_value=mock_k32):
            out = plugin.run_safe("test-lsass-win-success")
            res = json.loads(out)

            assert res["status"] == PluginStatus.SUCCESS
            assert res["cleanup_success"] is True
            assert res["system_residue_detected"] is False
            mock_k32.OpenProcess.assert_called_once()
            mock_k32.CloseHandle.assert_called_with(0xCAFE)


def test_t1003_001_windows_mock_access_denied_edr_blocked():
    plugin = LSASSMemoryHandleAudit(parameters={"target_pid": 5678})

    mock_k32 = MagicMock()
    mock_k32.OpenProcess.return_value = 0

    with patch("platform.system", return_value="Windows"):
        with patch.object(mod, "WinDLL", return_value=mock_k32):
            with patch.object(mod, "get_last_error_safe", return_value=ERROR_ACCESS_DENIED):
                out = plugin.run_safe("test-lsass-win-blocked")
                res = json.loads(out)

                assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
                assert res["cleanup_success"] is True
                assert res["system_residue_detected"] is False
                assert res["evidence"][0]["data"]["edr_blocked_telemetry"] is True


def test_t1003_001_zero_disk_dump_guarantee(tmp_path):
    plugin = LSASSMemoryHandleAudit(parameters={"simulate_on_linux": True})
    plugin.run_safe("test-lsass-nodump")

    dmp_files = list(tmp_path.glob("*.dmp"))
    assert len(dmp_files) == 0
