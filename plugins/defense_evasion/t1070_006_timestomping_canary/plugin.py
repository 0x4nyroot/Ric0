import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class TimestompingCanaryProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1070.006: Indicator Removal - Timestomping.
    Creates a temporary staging canary file, alters its MACE (mtime/atime) timestamps
    to test forensic timeline and EDR timestamp alteration detection, then cleans up.
    GEMINI.md Rule: Zero residue, temporary test files unlinked immediately in cleanup.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_epoch: int = int(self.parameters.get("target_epoch", 1609459200))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", False))
        self.file_path: str | None = None
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        test_file = f"/tmp/rric00_timestomp_{os.getpid()}.tmp"
        if not self.simulate:
            try:
                with open(test_file, "w", encoding="utf-8") as f:
                    f.write("timestomp_canary_payload\n")
                self.file_path = test_file

                orig_stat = os.stat(test_file)
                # Alter atime and mtime to target_epoch
                os.utime(test_file, (self.target_epoch, self.target_epoch))
                new_stat = os.stat(test_file)

                self.state = {
                    "technique": "T1070.006",
                    "file_path": test_file,
                    "original_mtime": int(orig_stat.st_mtime),
                    "modified_mtime": int(new_stat.st_mtime),
                    "target_epoch": self.target_epoch,
                    "timestomp_success": int(new_stat.st_mtime) == self.target_epoch,
                    "simulated": False,
                }
                return "SUCCESS"
            except OSError as e:
                self.state = {"error": str(e), "simulated": False}
                return "FAILED"

        self.state = {
            "technique": "T1070.006",
            "file_path": "IN_MEMORY",
            "original_mtime": 1700000000,
            "modified_mtime": self.target_epoch,
            "target_epoch": self.target_epoch,
            "timestomp_success": True,
            "simulated": True,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="timestomping_evidence",
                identifier="timestomping_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "target_epoch": self.target_epoch,
            "timestomp_verified": self.state.get("timestomp_success", False),
            "file_deleted": self.file_path is None or not os.path.exists(self.file_path),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="timestomp_verification_metric",
                identifier="timestomp_verification_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if self.file_path and os.path.exists(self.file_path):
            try:
                os.remove(self.file_path)
            except OSError:
                return False
            self.file_path = None
        self.state.clear()
        return True
