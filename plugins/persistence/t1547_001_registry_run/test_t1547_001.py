import importlib.util
import json
import os
from unittest.mock import MagicMock, patch
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1547_001_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
RegistryRunPersistence = mod.RegistryRunPersistence


def test_t1547_001_simulated_full_lifecycle_and_zero_residue():
    plugin = RegistryRunPersistence(
        parameters={
            "value_name": "Rric00TestCanary",
            "value_data": "C:\\Windows\\System32\\calc.exe",
            "simulate_on_linux": True,
        }
    )
    assert plugin.pre_check() is True

    out = plugin.run_safe("test-registry-run")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    evidence = res["evidence"][0]["data"]
    assert evidence["value_name"] == "Rric00TestCanary"
    assert evidence["value_written"] is True
    assert evidence["rollback_verified"] is True
    assert evidence["zero_residue"] is True
    assert len(evidence["value_data_sha256"]) == 64

    # Direct zero residue verification
    assert plugin.verify_zero_residue() is True


def test_t1547_001_rollback_on_exception():
    plugin = RegistryRunPersistence(
        parameters={
            "value_name": "Rric00CrashCanary",
            "simulate_on_linux": True,
        }
    )

    def crashing_execute():
        plugin.cleanup_coordinator.register_hook(
            plugin._in_situ_rollback, name="registry_run_rollback"
        )
        key_full = f"{plugin.root_key_name}\\{plugin.sub_key}\\{plugin.value_name}"
        plugin._simulated_registry[key_full] = plugin.value_data
        raise RuntimeError("Simulated crash mid-test")

    plugin.execute = crashing_execute
    out = plugin.run_safe("test-registry-crash")
    res = json.loads(out)

    assert res["status"] == PluginStatus.ERROR
    assert "Simulated crash" in res["message"]
    assert res["cleanup_success"] is True
    assert plugin.verify_zero_residue() is True


def test_t1547_001_windows_mock_winreg():
    mock_winreg = MagicMock()
    mock_key = MagicMock()
    mock_winreg.HKEY_CURRENT_USER = 0x80000001
    mock_winreg.REG_SZ = 1
    mock_winreg.KEY_SET_VALUE = 0x0002
    mock_winreg.KEY_QUERY_VALUE = 0x0001
    mock_winreg.CreateKeyEx.return_value.__enter__.return_value = mock_key
    mock_winreg.OpenKey.return_value.__enter__.return_value = mock_key

    # Values for QueryValueEx:
    # 1. Verification of written value during execute
    # Subsequent calls: FileNotFoundError indicating value was deleted
    call_count = 0
    def mock_query(key, val_name):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return ("C:\\Windows\\System32\\cmd.exe /c exit 0", 1)
        raise FileNotFoundError("Value not found")

    mock_winreg.QueryValueEx.side_effect = mock_query

    with patch.object(mod, "winreg", mock_winreg), patch("platform.system", return_value="Windows"):
        plugin = RegistryRunPersistence(
            parameters={
                "value_name": "Rric00MockWinCanary",
                "simulate_on_linux": False,
            }
        )
        assert plugin.pre_check() is True

        out = plugin.run_safe("test-mock-windows")
        res = json.loads(out)

        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False

        mock_winreg.SetValueEx.assert_called_once()
        mock_winreg.DeleteValue.assert_any_call(mock_key, "Rric00MockWinCanary")


def test_t1547_001_access_denied_blocked_by_defense():
    mock_winreg = MagicMock()
    mock_key = MagicMock()
    mock_winreg.HKEY_CURRENT_USER = 0x80000001
    mock_winreg.CreateKeyEx.side_effect = PermissionError("Access denied by EDR")
    mock_winreg.OpenKey.return_value.__enter__.return_value = mock_key
    mock_winreg.QueryValueEx.side_effect = FileNotFoundError("Not written")

    with patch.object(mod, "winreg", mock_winreg), patch("platform.system", return_value="Windows"):
        plugin = RegistryRunPersistence(
            parameters={
                "value_name": "Rric00BlockedCanary",
                "simulate_on_linux": False,
            }
        )
        out = plugin.run_safe("test-mock-blocked")
        res = json.loads(out)

        assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False


def test_t1547_001_idempotent_double_execution():
    plugin1 = RegistryRunPersistence(
        parameters={"value_name": "Rric00IdemCanary", "simulate_on_linux": True}
    )
    res1 = json.loads(plugin1.run_safe("test-idem-run1"))
    assert res1["status"] == PluginStatus.SUCCESS

    plugin2 = RegistryRunPersistence(
        parameters={"value_name": "Rric00IdemCanary", "simulate_on_linux": True}
    )
    res2 = json.loads(plugin2.run_safe("test-idem-run2"))
    assert res2["status"] == PluginStatus.SUCCESS
    assert plugin2.verify_zero_residue() is True
