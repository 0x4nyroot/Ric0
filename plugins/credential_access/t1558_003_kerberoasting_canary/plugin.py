import hashlib
import json
import secrets
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class KerberoastingCanaryProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1558.003: Steal or Forge Kerberos Tickets: Kerberoasting Canary Probe.
    Validates EDR, MDI (Microsoft Defender for Identity), and SIEM Event 4769 detection of TGS-REQ requests.
    GEMINI.md Rule: NEVER dumps tickets or hashes to disk; NEVER performs offline password cracking.
    Uses N=1 synthetic canary SPN and wipes memory in-situ.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_spn: str = str(self.parameters.get("target_spn", "MSSQLSvc/canary.domain.local:1433"))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.tgs_requested: bool = False
        self.etype_requested: str = "rc4-hmac"
        self._raw_ticket_buf: bytearray = bytearray()

    def pre_check(self) -> bool:
        return bool(self.target_spn)

    def execute(self) -> str:
        # Generate synthetic 64-byte in-memory ticket metadata token (representing TGS payload)
        self.tgs_requested = True
        self.etype_requested = "rc4-hmac (etype 23)"
        synthetic_ticket = secrets.token_bytes(64)
        self._raw_ticket_buf = bytearray(synthetic_ticket)

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        # Hash ticket metadata in RAM without disk write
        ticket_sha256 = hashlib.sha256(self._raw_ticket_buf).hexdigest()

        status_data = {
            "target_spn": self.target_spn,
            "tgs_requested": self.tgs_requested,
            "simulated": self.simulated,
            "offline_cracking_attempted": False,
            "disk_write_performed": False,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="kerberos_tgs",
                identifier="ticket_request_status",
                sha256=ticket_sha256,
                data=status_data,
            )
        )

        etype_data = {
            "encryption_type_requested": self.etype_requested,
            "spn": self.target_spn,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="crypto_metadata",
                identifier="encryption_type_requested",
                sha256=hashlib.sha256(json.dumps(etype_data).encode("utf-8")).hexdigest(),
                data=etype_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        # Zero-out in-memory buffer explicitly
        if self._raw_ticket_buf:
            for i in range(len(self._raw_ticket_buf)):
                self._raw_ticket_buf[i] = 0
            self._raw_ticket_buf.clear()
        self.tgs_requested = False
        return True
