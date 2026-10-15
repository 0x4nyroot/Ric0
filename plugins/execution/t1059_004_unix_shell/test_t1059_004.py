import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import UnixShellExecution


def test_t1059_004_unix_shell_success():
    plugin = UnixShellExecution(parameters={"command_probe": "echo 'rico_exec_probe' | tr a-z A-Z"})
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1059-004")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1059-004"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    stdout_art = next(e for e in res["evidence"] if e["identifier"] == "shell_stdout")
    assert "RICO_EXEC_PROBE" in stdout_art["data"]["output"]

    telem_art = next(e for e in res["evidence"] if e["identifier"] == "shell_execution_telemetry")
    assert telem_art["data"]["returncode"] == 0


def test_t1059_004_destructive_command_blocked():
    plugin = UnixShellExecution(parameters={"command_probe": "rm -rf /test_fake"})
    raw_json = plugin.run_safe("test-mitre-t1059-004-blocked")
    res = json.loads(raw_json)

    assert res["status"] == "BLOCKED_BY_DEFENSE"
