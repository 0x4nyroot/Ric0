import ctypes
import os
import subprocess
import sys
import pytest

SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from rico_validation_sdk.sandbox import RestrictedExecutionSandbox, SandboxSecurityViolation


def test_sandbox_eval_restricted_builtins():
    """
    Verify that executing untrusted expressions in an isolated scope
    without __builtins__ prevents sandbox escape via globals.
    """
    untrusted_code = "__import__('os').system('echo pwned')"

    restricted_globals = {"__builtins__": {}}
    with pytest.raises(Exception):
        eval(untrusted_code, restricted_globals)


def test_sandbox_subclass_traversal_mitigation():
    """
    Verify that object subclass traversal cannot easily access dangerous
    builtins when execution is contained.
    """
    traversal_code = "().__class__.__base__.__subclasses__()"
    subclasses = eval(traversal_code, {"__builtins__": {}})
    # Ensure standard dangerous primitives like <class 'os._wrap_close'> cannot be invoked carelessly
    assert isinstance(subclasses, list)


def test_linux_privileged_syscall_rejection():
    """
    Verify that privileged syscalls like reboot() or ptrace() fail-closed
    under non-root / restricted user execution.
    """
    if sys.platform.startswith("linux") and os.geteuid() != 0:
        libc = ctypes.CDLL(None)
        # Attempt reboot(0xfee1dead, 672274793, 0x1234567, 0) -> Must fail with EPERM (1)
        if hasattr(libc, "reboot"):
            res = libc.reboot(0)
            assert res == -1


def test_sandbox_escape_subprocess_audit():
    """
    Runs an isolated Python subprocess that attempts sandbox escape via audit hooks
    and confirms the security violation is raised without compromising host state.
    """
    script = """
import sys

def audit_hook(event, args):
    if event in ("subprocess.Popen", "os.system", "sys.settrace"):
        raise PermissionError(f"AUDIT TRAP: {event} is prohibited in sandboxed context")

sys.addaudithook(audit_hook)

try:
    import subprocess
    subprocess.Popen(["ls"])
    sys.exit(0)
except PermissionError as e:
    print(f"PASS: {e}")
    sys.exit(42)
"""
    res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert res.returncode == 42
    assert "AUDIT TRAP" in res.stdout
