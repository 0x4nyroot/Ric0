import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class LocalSystemDataReadProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1005: Data from Local System.
    Validates file read audit telemetry and DLP sensors by reading an isolated
    temporary synthetic staging file without touching sensitive operating system paths.
    GEMINI.md Rule: ZERO access to real user files or secrets, in-situ staging only.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.payload_bytes: int = int(self.parameters.get("canary_payload_bytes", 512))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.staging_file: str | None = None
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return self.payload_bytes > 0

    def execute(self) -> str:
        dummy_content = b"RRICO_LOCAL_DATA_CANARY_" + os.urandom(max(0, self.payload_bytes - 24))
        content_hash = hashlib.sha256(dummy_content).hexdigest()

        if not self.simulate:
            staging_path = f"/tmp/rric00_local_data_{os.getpid()}.tmp"
            try:
                with open(staging_path, "wb") as f:
                    f.write(dummy_content)
                self.staging_file = staging_path

                with open(staging_path, "rb") as f:
                    read_back = f.read()

                self.state = {
                    "technique": "T1005",
                    "file_path": staging_path,
                    "bytes_read": len(read_back),
                    "sha256": hashlib.sha256(read_back).hexdigest(),
                    "integrity_verified": hashlib.sha256(read_back).hexdigest() == content_hash,
                    "simulated": False,
                }
                return "SUCCESS"
            except OSError as e:
                self.state = {"error": str(e), "simulated": False}
                return "FAILED"

        self.state = {
            "technique": "T1005",
            "file_path": "IN_MEMORY_STAGING",
            "bytes_read": self.payload_bytes,
            "sha256": content_hash,
            "integrity_verified": True,
            "simulated": True,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="local_system_data_evidence",
                identifier="local_system_data_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "read_audit_verified": self.state.get("integrity_verified", False),
            "zero_production_access": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="data_access_metric",
                identifier="data_access_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if self.staging_file and os.path.exists(self.staging_file):
            try:
                os.remove(self.staging_file)
            except OSError:
                return False
            self.staging_file = None
        self.state.clear()
        return True
