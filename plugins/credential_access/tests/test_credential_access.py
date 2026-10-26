import importlib.util
import json
import os
import sys
from unittest.mock import MagicMock, patch
import pytest

from rico_validation_sdk import PluginStatus

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))


def load_plugin(rel_path: str, class_name: str):
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"test_mod_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, class_name)


def test_t1003_001_lsass_suite_lifecycle():
    cls = load_plugin("plugins/credential_access/t1003_001_lsass_access/plugin.py", "LSASSMemoryHandleAudit")
    plugin = cls(parameters={"simulate_on_linux": True})
    out = plugin.run_safe("test-lsass-suite")
    res = json.loads(out)
    assert res["status"] in (PluginStatus.SUCCESS, PluginStatus.BLOCKED_BY_DEFENSE)
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False


def test_t1003_008_shadow_suite_lifecycle():
    cls = load_plugin("plugins/credential_access/t1003_008_shadow_access/plugin.py", "ShadowAccessAudit")
    plugin = cls(parameters={"target_shadow_path": "/etc/shadow"})
    out = plugin.run_safe("test-shadow-suite")
    res = json.loads(out)
    assert res["status"] in (PluginStatus.SUCCESS, PluginStatus.BLOCKED_BY_DEFENSE)
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False


def test_t1555_003_browser_vault_suite_lifecycle():
    cls = load_plugin("plugins/credential_access/t1555_003_browser_vault/plugin.py", "BrowserVaultAudit")
    plugin = cls(parameters={"test_synthetic_dpapi": True})
    out = plugin.run_safe("test-vault-suite")
    res = json.loads(out)
    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
