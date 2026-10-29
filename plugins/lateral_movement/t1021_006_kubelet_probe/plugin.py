import hashlib
import json
import socket
import ssl
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class KubeletAPIProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1021.006: Remote Services: Kubelet API Probe.
    Probes port 10250 (HTTPS) on target host to determine if unauthenticated/anonymous access
    is allowed (e.g. GET /pods or GET /runningpods/).
    GEMINI.md Rule: Immediately closes TCP socket after initial handshake/status read; zero data exfiltration.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 10250))
        self.timeout: int = int(self.parameters.get("timeout_seconds", 2))
        self.port_open: bool = False
        self.status_code: int = 0
        self.auth_enforced: bool = True
        self.response_summary: str = ""

    def pre_check(self) -> bool:
        return bool(self.target_host and self.target_port > 0)

    def execute(self) -> str:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        raw_sock = None
        s = None
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.settimeout(float(self.timeout))
            raw_sock.connect((self.target_host, self.target_port))
            self.port_open = True

            # Attempt TLS wrap
            s = ctx.wrap_socket(raw_sock, server_hostname=self.target_host)
            s.settimeout(float(self.timeout))

            # Send minimal HTTP HEAD request to /pods
            req = f"HEAD /pods HTTP/1.1\r\nHost: {self.target_host}:{self.target_port}\r\nUser-Agent: Rric00-KubeletProbe\r\nConnection: close\r\n\r\n"
            s.sendall(req.encode("utf-8"))

            resp = s.recv(512)
            if resp:
                status_line = resp.decode("latin-1", errors="ignore").splitlines()[0]
                self.response_summary = status_line
                if " 200 " in status_line:
                    self.status_code = 200
                    self.auth_enforced = False
                elif " 401 " in status_line:
                    self.status_code = 401
                    self.auth_enforced = True
                elif " 403 " in status_line:
                    self.status_code = 403
                    self.auth_enforced = True
                else:
                    self.status_code = 999
            return "SUCCESS"
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            self.port_open = False
            self.response_summary = f"CONNECTION_FAILED: {type(e).__name__}"
            return "SUCCESS"
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            elif raw_sock is not None:
                try:
                    raw_sock.close()
                except Exception:
                    pass

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        probe_data = {
            "target_host": self.target_host,
            "target_port": self.target_port,
            "port_open": self.port_open,
            "status_code": self.status_code,
            "response_summary": self.response_summary,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="network_probe",
                identifier="kubelet_probe_result",
                sha256=hashlib.sha256(json.dumps(probe_data).encode("utf-8")).hexdigest(),
                data=probe_data,
            )
        )

        auth_data = {
            "auth_enforced": self.auth_enforced,
            "anonymous_access_detected": bool(self.port_open and not self.auth_enforced),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="security_control",
                identifier="authentication_enforced",
                sha256=hashlib.sha256(json.dumps(auth_data).encode("utf-8")).hexdigest(),
                data=auth_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.port_open = False
        self.status_code = 0
        self.auth_enforced = True
        self.response_summary = ""
        return True
