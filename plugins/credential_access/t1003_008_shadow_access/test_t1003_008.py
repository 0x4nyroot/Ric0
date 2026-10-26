import importlib.util
import json
import os
import sys
from unittest.mock import patch
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1003_008_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
ShadowAccessAudit = mod.ShadowAccessAudit


def test_t1003_008_real_or_mock_unprivileged_eacces():
    plugin = ShadowAccessAudit(parameters={"target_shadow_path": "/etc/shadow"})
    if os.geteuid() != 0:
        out = plugin.run_safe("test-shadow-unpriv")
        res = json.loads(out)
        assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False
        assert res["evidence"][0]["data"]["eacces_enforced"] is True


def test_t1003_008_mock_privileged_access(tmp_path):
    mock_shadow = tmp_path / "mock_shadow"
    mock_shadow.write_text("root:$6$fakehash:19000:0:99999:7:::\n")

    plugin = ShadowAccessAudit(parameters={"target_shadow_path": str(mock_shadow)})
    out = plugin.run_safe("test-shadow-priv")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert res["evidence"][0]["data"]["access_permitted"] is True
    raw_evidence_str = json.dumps(res["evidence"])
    assert "fakehash" not in raw_evidence_str


def test_t1003_008_file_not_found():
    plugin = ShadowAccessAudit(parameters={"target_shadow_path": "/nonexistent/shadow"})
    out = plugin.run_safe("test-shadow-missing")
    res = json.loads(out)

    assert res["status"] == PluginStatus.FAILED
    assert res["cleanup_success"] is True
