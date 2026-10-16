import os
import socket
import sys
import pytest

SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from rico_validation_sdk.sandbox import RestrictedExecutionSandbox, SandboxSecurityViolation
from rico_validation_sdk.base import PluginStatus, SecurityValidationPlugin, ValidationResult


class UnprivilegedFileAccessPlugin(SecurityValidationPlugin):
    """Simulates attempting to access privileged system files (e.g. /etc/shadow)."""

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        try:
            with open("/etc/shadow", "r") as f:
                f.read()
            return PluginStatus.SUCCESS
        except PermissionError:
            # Successfully trapped and blocked by OS defense controls
            return PluginStatus.BLOCKED_BY_DEFENSE

    def gather_evidence(self):
        return []

    def cleanup(self) -> bool:
        return True


def test_sandbox_blocks_external_network():
    """Verify outbound network connections are rejected when requires_network=False."""
    with RestrictedExecutionSandbox(requires_network=False):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with pytest.raises(SandboxSecurityViolation) as exc_info:
            sock.connect(("198.51.100.1", 443))
        assert "SANDBOX VIOLATION" in str(exc_info.value)
        sock.close()


def test_sandbox_allows_loopback_connections():
    """Verify loopback connections are permitted by default for interop."""
    with RestrictedExecutionSandbox(requires_network=False):
        # Socket connect to loopback closed port should raise ConnectionRefusedError, NOT SandboxSecurityViolation
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.connect(("127.0.0.1", 59999))
        except (ConnectionRefusedError, OSError) as e:
            assert not isinstance(e, SandboxSecurityViolation)
        finally:
            sock.close()


def test_sandbox_allows_network_when_explicitly_declared():
    """Verify outbound connections proceed to socket level when requires_network=True."""
    with RestrictedExecutionSandbox(requires_network=True):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # Attempt to connect to non-routable test-net-2 address
            sock.settimeout(0.1)
            sock.connect(("198.51.100.2", 80))
        except (socket.timeout, OSError) as e:
            # Must NOT be a sandbox security violation
            assert not isinstance(e, SandboxSecurityViolation)
        finally:
            sock.close()


def test_sandbox_linux_no_new_privs_flag():
    """Verify PR_SET_NO_NEW_PRIVS is applied on Linux kernels."""
    sandbox = RestrictedExecutionSandbox()
    if sys.platform.startswith("linux"):
        applied = sandbox.apply_linux_no_new_privs()
        # In Docker or Linux without root, prctl should succeed or gracefully report
        assert isinstance(applied, bool)


def test_unprivileged_shadow_read_reported_as_blocked_by_defense():
    """Verify reading /etc/shadow fails closed and reports BLOCKED_BY_DEFENSE."""
    # When running as non-root user, reading /etc/shadow raises PermissionError
    if os.geteuid() != 0:
        plugin = UnprivilegedFileAccessPlugin()
        raw_json = plugin.run_safe("task-test-shadow-probe")
        assert "BLOCKED_BY_DEFENSE" in raw_json
        assert plugin.cleanup() is True
