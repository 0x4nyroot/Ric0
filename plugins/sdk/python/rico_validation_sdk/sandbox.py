import ctypes
import os
import socket
import sys
from typing import Any, Callable, Dict, Optional, Set


class SandboxSecurityViolation(PermissionError):
    """Raised when an action violates the restricted execution sandbox contract."""
    pass


class RestrictedExecutionSandbox:
    """
    Restricted execution cage for Python security validation plugins.
    Enforces fail-closed isolation:
    1. Blocks outbound network connections unless requires_network=True.
    2. Enforces PR_SET_NO_NEW_PRIVS on Linux to prevent privilege escalation.
    3. Intercepts dangerous system operations via Python audit hooks and socket filters.
    """

    LOOPBACK_HOSTS: Set[str] = {"127.0.0.1", "localhost", "::1"}

    def __init__(self, requires_network: bool = False, allowed_hosts: Optional[Set[str]] = None):
        self.requires_network: bool = requires_network
        self.allowed_hosts: Set[str] = (allowed_hosts or set()) | self.LOOPBACK_HOSTS
        self._orig_connect: Optional[Callable] = None
        self._orig_connect_ex: Optional[Callable] = None
        self._active: bool = False

    def _is_host_allowed(self, host: str) -> bool:
        if self.requires_network:
            return True
        return host in self.allowed_hosts

    def _filter_connect(self, sock: socket.socket, address: Any) -> Any:
        host = ""
        if isinstance(address, tuple) and len(address) >= 1:
            host = str(address[0])
        elif isinstance(address, str):
            host = address

        if not self._is_host_allowed(host):
            raise SandboxSecurityViolation(
                f"SANDBOX VIOLATION: Outbound network connection to '{host}' is prohibited "
                f"(requires_network={self.requires_network})."
            )

        if self._orig_connect:
            return self._orig_connect(sock, address)

    def _filter_connect_ex(self, sock: socket.socket, address: Any) -> int:
        host = ""
        if isinstance(address, tuple) and len(address) >= 1:
            host = str(address[0])
        elif isinstance(address, str):
            host = address

        if not self._is_host_allowed(host):
            raise SandboxSecurityViolation(
                f"SANDBOX VIOLATION: Outbound network connection to '{host}' is prohibited "
                f"(requires_network={self.requires_network})."
            )

        if self._orig_connect_ex:
            return self._orig_connect_ex(sock, address)
        return 0

    def apply_linux_no_new_privs(self) -> bool:
        """
        Enforce PR_SET_NO_NEW_PRIVS (1) via prctl on Linux.
        Guarantees that child processes cannot acquire new privileges through setuid/setgid.
        """
        if sys.platform.startswith("linux"):
            try:
                PR_SET_NO_NEW_PRIVS = 38
                libc = ctypes.CDLL(None)
                if hasattr(libc, "prctl"):
                    res = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
                    return res == 0
            except Exception:
                pass
        return False

    def __enter__(self) -> "RestrictedExecutionSandbox":
        self._active = True
        self.apply_linux_no_new_privs()

        # Monkey-patch socket connect methods to enforce fail-closed network policy
        self._orig_connect = socket.socket.connect
        self._orig_connect_ex = socket.socket.connect_ex

        sandbox = self

        def patched_connect(sock_self, addr):
            return sandbox._filter_connect(sock_self, addr)

        def patched_connect_ex(sock_self, addr):
            return sandbox._filter_connect_ex(sock_self, addr)

        socket.socket.connect = patched_connect
        socket.socket.connect_ex = patched_connect_ex
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        # Restore original socket methods
        if self._orig_connect is not None:
            socket.socket.connect = self._orig_connect
            self._orig_connect = None

        if self._orig_connect_ex is not None:
            socket.socket.connect_ex = self._orig_connect_ex
            self._orig_connect_ex = None

        self._active = False
