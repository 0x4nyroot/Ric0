import json
import os
import subprocess
import sys
import tempfile

SDK_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
T1082_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../discovery/t1082_system_info/plugin.py")
)


def run_cli_subprocess(args, stdin_data=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = SDK_DIR + (":" + env.get("PYTHONPATH", "") if env.get("PYTHONPATH") else "")
    cmd = [sys.executable, "-m", "rico_validation_sdk.cli"] + args
    return subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        env=env,
    )


def test_cli_t1082_success():
    args = [
        "--plugin-path", T1082_PATH,
        "--plugin-id", "test-t1082-cli",
        "--params-json", json.dumps({"inspect_cpu_info": True}),
    ]
    proc = run_cli_subprocess(args)
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["plugin_id"] == "test-t1082-cli"
    assert data["status"] == "SUCCESS"
    assert data["cleanup_success"] is True


def test_cli_params_stdin():
    args = [
        "--plugin-path", T1082_PATH,
        "--plugin-id", "test-t1082-stdin",
        "--params-stdin",
    ]
    stdin_json = json.dumps({"inspect_cpu_info": True, "timeout_seconds": 10})
    proc = run_cli_subprocess(args, stdin_data=stdin_json)
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["plugin_id"] == "test-t1082-stdin"
    assert data["status"] == "SUCCESS"


def test_cli_precheck_failure_exit_code_2():
    mock_plugin_code = """
from rico_validation_sdk import SecurityValidationPlugin

class MockPrecheckFail(SecurityValidationPlugin):
    def pre_check(self):
        return False
    def execute(self):
        return "SUCCESS"
    def gather_evidence(self):
        return []
    def cleanup(self):
        return True
"""
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(mock_plugin_code)
        f.flush()
        temp_plugin = f.name

    try:
        args = [
            "--plugin-path", temp_plugin,
            "--plugin-id", "mock-precheck-fail",
        ]
        proc = run_cli_subprocess(args)
        assert proc.returncode == 2
        data = json.loads(proc.stdout)
        assert data["status"] == "PRECHECK_FAILED"
    finally:
        os.remove(temp_plugin)


def test_cli_blocked_by_defense_exit_code_3():
    mock_plugin_code = """
from rico_validation_sdk import SecurityValidationPlugin

class MockBlocked(SecurityValidationPlugin):
    def pre_check(self):
        return True
    def execute(self):
        return "BLOCKED_BY_DEFENSE"
    def gather_evidence(self):
        return []
    def cleanup(self):
        return True
"""
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(mock_plugin_code)
        f.flush()
        temp_plugin = f.name

    try:
        args = [
            "--plugin-path", temp_plugin,
            "--plugin-id", "mock-blocked",
        ]
        proc = run_cli_subprocess(args)
        assert proc.returncode == 3
        data = json.loads(proc.stdout)
        assert data["status"] == "BLOCKED_BY_DEFENSE"
    finally:
        os.remove(temp_plugin)


def test_cli_error_exit_code_4():
    mock_plugin_code = """
from rico_validation_sdk import SecurityValidationPlugin

class MockCrash(SecurityValidationPlugin):
    def pre_check(self):
        return True
    def execute(self):
        raise RuntimeError("simulated crash")
    def gather_evidence(self):
        return []
    def cleanup(self):
        return True
"""
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(mock_plugin_code)
        f.flush()
        temp_plugin = f.name

    try:
        args = [
            "--plugin-path", temp_plugin,
            "--plugin-id", "mock-crash",
        ]
        proc = run_cli_subprocess(args)
        assert proc.returncode == 4
        data = json.loads(proc.stdout)
        assert data["status"] == "ERROR"
        assert "simulated crash" in data["message"]
    finally:
        os.remove(temp_plugin)


def test_cli_non_existent_file_exit_code_4():
    args = [
        "--plugin-path", "/non/existent/path/plugin.py",
        "--plugin-id", "not-found",
    ]
    proc = run_cli_subprocess(args)
    assert proc.returncode == 4
    data = json.loads(proc.stdout)
    assert data["status"] == "ERROR"
    assert "not found" in data["message"].lower()
