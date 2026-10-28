import importlib.util
import json
import os
import sys

from rico_validation_sdk import PluginStatus

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))


def load_plugin(rel_path: str, class_name: str):
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"test_lat_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, class_name)


def test_t1021_001_rdp_suite_precheck_and_cleanup():
    cls = load_plugin("plugins/lateral_movement/t1021_001_rdp_probe/plugin.py", "RDPPortProbe")
    plugin = cls(parameters={"target_host": "127.0.0.1", "target_port": 1})
    out = plugin.run_safe("test-rdp-suite")
    res = json.loads(out)
    assert res["status"] in (PluginStatus.SUCCESS, PluginStatus.BLOCKED_BY_DEFENSE)
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False


def test_t1021_002_smb_suite_precheck_and_cleanup():
    cls = load_plugin("plugins/lateral_movement/t1021_002_smb_share/plugin.py", "SMBShareProbe")
    plugin = cls(parameters={"target_host": "127.0.0.1", "target_port": 1})
    out = plugin.run_safe("test-smb-suite")
    res = json.loads(out)
    assert res["status"] in (PluginStatus.SUCCESS, PluginStatus.BLOCKED_BY_DEFENSE)
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False


def test_t1021_004_ssh_suite_precheck_and_cleanup():
    path = "plugins/lateral_movement/t1021_004_ssh_probe/plugin.py"
    cls = load_plugin(path, "SSHProbe")
    params = {"target_host": "127.0.0.1", "target_port": 1, "audit_agent_socket": False}
    plugin = cls(parameters=params)
    out = plugin.run_safe("test-ssh-suite")
    res = json.loads(out)
    assert res["status"] in (PluginStatus.SUCCESS, PluginStatus.BLOCKED_BY_DEFENSE)
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
