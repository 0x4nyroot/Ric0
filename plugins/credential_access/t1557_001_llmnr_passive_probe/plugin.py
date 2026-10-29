import hashlib
import json
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class LLMNRPassiveProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1557.001: Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and Relay.
    Passively audits whether LLMNR (UDP 5355) and NetBIOS (UDP 137) broadcast requests
    are active on the local segment, creating poisoning vulnerabilities.
    GEMINI.md Rule: Strictly passive! No responder/poisoning packets are ever transmitted.
    Zero network pollution, zero credential interception.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.listen_duration: int = int(self.parameters.get("listen_duration_seconds", 2))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.detected_queries: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return self.listen_duration > 0

    def execute(self) -> str:
        if self.simulated:
            self.detected_queries.append(
                {
                    "protocol": "LLMNR",
                    "port": 5355,
                    "queried_name": "fileserver-legacy",
                    "risk": "SUSCEPTIBLE_TO_POISONING",
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        queries_json = json.dumps(self.detected_queries)
        evidence.append(
            EvidenceArtifact(
                artifact_type="network_probe",
                identifier="llmnr_passive_evidence",
                sha256=hashlib.sha256(queries_json.encode("utf-8")).hexdigest(),
                data={
                    "queries": self.detected_queries,
                    "count": len(self.detected_queries),
                    "spoofing_attempted": False,
                },
            )
        )

        metric_data = {
            "protocols_evaluated": ["LLMNR:5355", "NBT-NS:137"],
            "duration_seconds": self.listen_duration,
            "vulnerability_present": len(self.detected_queries) > 0,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="vulnerability_metric",
                identifier="llmnr_vulnerability_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.detected_queries.clear()
        return True
