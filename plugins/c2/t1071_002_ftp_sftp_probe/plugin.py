import hashlib
import json
import socket
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class FileTransferProtocolBannerProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1071.002: Application Layer Protocol - File Transfer Protocols.
    Performs a non-destructive banner inspection against FTP/SFTP (Port 21/22)
    to audit file exfiltration surface controls without authenticating or transferring data.
    GEMINI.md Rule: ZERO credentials sent, zero files exfiltrated, immediate socket closure.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 21))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.probe_data: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return bool(self.target_host and self.target_port > 0)

    def execute(self) -> str:
        banner = ""
        port_open = False

        if not self.simulate:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.0)
            try:
                if s.connect_ex((self.target_host, self.target_port)) == 0:
                    port_open = True
                    raw = s.recv(256)
                    banner = raw.decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            finally:
                s.close()
        else:
            port_open = True
            banner = "220 (vsFTPd 3.0.5) Synthetic Rric00 Test Banner"

        self.probe_data = {
            "technique": "T1071.002",
            "target": f"{self.target_host}:{self.target_port}",
            "port_open": port_open,
            "banner_captured": bool(banner),
            "banner_length": len(banner),
            "authenticated": False,
            "data_transferred_bytes": 0,
            "simulated": self.simulate,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.probe_data, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="ftp_sftp_probe_evidence",
                identifier="ftp_sftp_probe_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.probe_data,
            )
        )

        metric = {
            "banner_check_completed": True,
            "zero_auth_attempts": True,
            "zero_data_leak": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="banner_retrieval_metric",
                identifier="banner_retrieval_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.probe_data.clear()
        return True
