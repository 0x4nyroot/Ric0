import hashlib
import json
import socket
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class DCOMServiceProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1021.003: Remote Services - Distributed Component Object Model (DCOM).
    Performs a single, bounded synthetic TCP connection check against Port 135 (RPC Endpoint Mapper).
    GEMINI.md Rule: Zero credentials transmitted, no RPC calls issued, socket closed immediately.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 135))
        self.timeout: int = int(self.parameters.get("timeout_seconds", 1))
        self.probe_result: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return bool(self.target_host and self.target_port > 0)

    def execute(self) -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        port_open = False
        err_msg = ""
        try:
            res = s.connect_ex((self.target_host, self.target_port))
            port_open = res == 0
        except Exception as e:
            err_msg = str(e)
        finally:
            s.close()

        self.probe_result = {
            "technique": "T1021.003",
            "target_host": self.target_host,
            "target_port": self.target_port,
            "port_open": port_open,
            "error": err_msg,
            "credentials_sent": False,
            "rpc_packets_transmitted": 0,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.probe_result, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="dcom_probe_evidence",
                identifier="dcom_probe_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.probe_result,
            )
        )

        metric = {
            "target_port": self.target_port,
            "dcom_exposure": self.probe_result.get("port_open", False),
            "zero_residue": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="dcom_connectivity_metric",
                identifier="dcom_connectivity_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.probe_result.clear()
        return True
