import hashlib
import json
import os
import socket
import stat
import time
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

SSH_CLIENT_BANNER = b"SSH-2.0-Rric00_Security_Validation_Probe_1.0\r\n"


class SSHProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1021.004: Remote Services - SSH Service and Agent Forwarding Audit.
    Validates EDR, network segmentation, and auditd detection of SSH port probing and
    agent socket exposure.
    GEMINI.md Rule: NEVER performs credential brute forcing or interactive shell execution.
    Only exchanges RFC 4253 protocol identification banners and tests local agent presence.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 22))
        self.connected: bool = False
        self.remote_banner: str = ""
        self.ssh_auth_sock_detected: bool = False
        self.ssh_auth_sock_path: str = ""
        self.latency_ms: float = 0.0
        self.os_error_code: int = 0
        self._sock: socket.socket | None = None

    def pre_check(self) -> bool:
        return bool(self.target_host) and (1 <= self.target_port <= 65535)

    def _audit_local_agent_socket(self) -> None:
        """Check for active $SSH_AUTH_SOCK in current process environment without querying keys."""
        sock_path = os.environ.get("SSH_AUTH_SOCK", "")
        if sock_path and os.path.exists(sock_path):
            try:
                st = os.stat(sock_path)
                if stat.S_ISSOCK(st.st_mode):
                    self.ssh_auth_sock_detected = True
                    self.ssh_auth_sock_path = sock_path
            except Exception:
                pass

    def execute(self) -> str:
        self.cleanup_coordinator.register_hook(
            self._close_socket, name="ssh_socket_cleanup"
        )

        if self.parameters.get("audit_agent_socket", True):
            self._audit_local_agent_socket()

        start_time = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock = sock
            sock.settimeout(min(self.timeout_seconds, 5.0))

            sock.connect((self.target_host, self.target_port))
            self.connected = True

            # Send synthetic client identification banner
            sock.sendall(SSH_CLIENT_BANNER)

            # Read server protocol banner
            # (RFC 4253 Section 4.2: Max 255 bytes line ending with \r\n)
            buf = bytearray()
            while len(buf) < 255:
                chunk = sock.recv(1)
                if not chunk:
                    break
                buf.extend(chunk)
                if chunk == b"\n":
                    break

            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            banner_str = buf.decode("utf-8", errors="replace").strip()
            if banner_str.startswith("SSH-"):
                self.remote_banner = banner_str

            self._close_socket()
            return PluginStatus.SUCCESS

        except (TimeoutError, ConnectionRefusedError) as ex:
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.connected = False
            self.os_error_code = getattr(ex, "errno", 111)
            self._close_socket()
            return PluginStatus.BLOCKED_BY_DEFENSE

        except Exception as ex:
            self.latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.os_error_code = getattr(ex, "errno", -1)
            self._close_socket()
            return PluginStatus.FAILED

    def _close_socket(self) -> None:
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            finally:
                self._sock = None

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "ssh_service_status": {
                "connected": self.connected,
                "banner_detected": bool(self.remote_banner),
            },
            "target_endpoint": f"{self.target_host}:{self.target_port}",
            "remote_banner": self.remote_banner,
            "ssh_auth_sock_detected": self.ssh_auth_sock_detected,
            "ssh_auth_sock_path": self.ssh_auth_sock_path,
            "latency_ms": round(self.latency_ms, 2),
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="socket",
                identifier="ssh_service_status",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._close_socket()
        return True

    def verify_zero_residue(self) -> bool:
        return self._sock is None
