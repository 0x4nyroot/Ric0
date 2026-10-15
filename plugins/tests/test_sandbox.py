import os
import socket
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python")))

from rico_validation_sdk.sandbox import RestrictedExecutionSandbox, SandboxSecurityViolation


def test_sandbox_blocks_unauthorized_network():
    with RestrictedExecutionSandbox(requires_network=False) as sandbox:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(SandboxSecurityViolation) as exc_info:
                s.connect(("8.8.8.8", 53))
            assert "Outbound network connection to '8.8.8.8' is prohibited" in str(exc_info.value)
        finally:
            s.close()


def test_sandbox_allows_loopback_by_default():
    with RestrictedExecutionSandbox(requires_network=False) as sandbox:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # Connecting to a closed port on 127.0.0.1 raises ConnectionRefusedError,
            # but MUST NOT raise SandboxSecurityViolation
            try:
                s.connect(("127.0.0.1", 54321))
            except ConnectionRefusedError:
                pass  # Loopback allowed by sandbox
        finally:
            s.close()


def test_sandbox_allows_network_when_declared():
    with RestrictedExecutionSandbox(requires_network=True) as sandbox:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # When requires_network=True, connect attempt does not fail with SandboxSecurityViolation
            try:
                s.connect(("1.1.1.1", 53))
            except (ConnectionRefusedError, OSError):
                pass
        finally:
            s.close()


def test_sandbox_restores_socket_on_exit():
    original_connect = socket.socket.connect
    with RestrictedExecutionSandbox(requires_network=False):
        assert socket.socket.connect != original_connect

    # After exit, original method must be cleanly restored
    assert socket.socket.connect == original_connect


def test_sandbox_linux_no_new_privs():
    sandbox = RestrictedExecutionSandbox()
    # On Linux, verify calling prctl doesn't crash
    if sys.platform.startswith("linux"):
        res = sandbox.apply_linux_no_new_privs()
        assert isinstance(res, bool)
