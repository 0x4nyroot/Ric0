import hashlib
import json
import socket
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class NetworkServiceScanProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1046: Network Service Discovery.
    Performs a strictly bounded, non-saturating TCP port scan (N <= 5 ports)
    to test network IDS/IPS and firewall telemetry.
    GEMINI.md Rule: Maximum 5 ports, zero flooding, immediate socket closure.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        raw_ports = self.parameters.get("target_ports", [22, 80, 443, 5099])
        # Enforce hard ceiling of 5 ports per GEMINI.md rate limit principles
        self.target_ports: list[int] = [int(p) for p in raw_ports][:5]
        self.scan_results: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return bool(self.target_host and len(self.target_ports) > 0)

    def execute(self) -> str:
        for port in self.target_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            is_open = False
            try:
                res = s.connect_ex((self.target_host, port))
                is_open = res == 0
            except Exception:
                pass
            finally:
                s.close()

            self.scan_results.append(
                {
                    "port": port,
                    "state": "OPEN" if is_open else "CLOSED_OR_FILTERED",
                    "transport": "TCP",
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        data = {
            "technique": "T1046",
            "target_host": self.target_host,
            "ports_scanned_count": len(self.scan_results),
            "results": self.scan_results,
        }
        raw_json = json.dumps(data, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="network_service_scan_evidence",
                identifier="network_service_scan_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=data,
            )
        )

        open_count = sum(1 for r in self.scan_results if r["state"] == "OPEN")
        metric = {
            "scanned_ports": len(self.scan_results),
            "open_services": open_count,
            "rate_limited_n_le_5": len(self.scan_results) <= 5,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="port_scan_metric",
                identifier="port_scan_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.scan_results.clear()
        return True
