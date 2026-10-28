import importlib.util
import json
import os
from unittest.mock import patch

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1555_003_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
BrowserVaultAudit = mod.BrowserVaultAudit
CANARY_TEST_BLOB = mod.CANARY_TEST_BLOB


def test_t1555_003_synthetic_vault_roundtrip():
    params = {"audit_browser_paths": False, "test_synthetic_dpapi": True}
    plugin = BrowserVaultAudit(parameters=params)
    assert plugin.pre_check() is True
    out = plugin.run_safe("test-vault-roundtrip")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    evidence_data = res["evidence"][0]["data"]
    assert evidence_data["synthetic_canary_verified"] is True
    assert evidence_data["dpapi_status"]["dpapi_verified"] is True


def test_t1555_003_browser_store_discovery(tmp_path):
    fake_chrome = tmp_path / "Login Data"
    fake_chrome.write_bytes(b"SQLite format 3\x00")

    params = {"audit_browser_paths": True, "test_synthetic_dpapi": False}
    plugin = BrowserVaultAudit(parameters=params)
    with patch.object(plugin, "_discover_browser_stores", return_value=[str(fake_chrome)]):
        out = plugin.run_safe("test-vault-store")
        res = json.loads(out)

        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        evidence_data = res["evidence"][0]["data"]
        assert evidence_data["stores_detected_count"] == 1
        assert "Login Data" in evidence_data["browser_vault_audit"]["stores_detected"]


def test_t1555_003_cleanup_wipes_buffers():
    plugin = BrowserVaultAudit()
    plugin.execute()
    assert len(plugin._temp_buffers) > 0

    plugin.cleanup()
    assert len(plugin._temp_buffers) == 0
    assert plugin.verify_zero_residue() is True
