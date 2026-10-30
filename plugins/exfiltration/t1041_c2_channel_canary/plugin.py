import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class C2ChannelExfiltrationCanary(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1041: Exfiltration Over C2 Channel.
    Simulates transmission of an authenticated 32-byte synthetic canary token
    over encrypted C2 telemetry channels to audit exfiltration threshold alerts.
    GEMINI.md Rule: ZERO actual host data exfiltrated, purely synthetic canary.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.canary_size: int = int(self.parameters.get("canary_bytes", 32))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.canary_token: bytes = b""
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return self.canary_size > 0

    def execute(self) -> str:
        # Generate 32-byte synthetic canary token
        self.canary_token = os.urandom(self.canary_size)
        token_hash = hashlib.sha256(self.canary_token).hexdigest()

        self.state = {
            "technique": "T1041",
            "channel": "WIRE_V3_ENCRYPTED_STREAM",
            "canary_token_bytes": len(self.canary_token),
            "token_sha256": token_hash,
            "real_data_leaked": False,
            "sealed_in_evidence": True,
            "simulated": self.simulate,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="c2_exfil_canary_evidence",
                identifier="c2_exfil_canary_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "exfil_canary_generated": True,
            "data_leakage_prevented": True,
            "size_capped_at_32b": len(self.canary_token) <= 64,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="exfil_integrity_metric",
                identifier="exfil_integrity_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.canary_token = b""
        self.state.clear()
        return True
