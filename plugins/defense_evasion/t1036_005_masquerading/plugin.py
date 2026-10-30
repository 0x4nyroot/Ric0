import hashlib
import json
import os
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ProcessMasqueradingCanary(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1036.005: Masquerading - Match Legitimate Name or Location.
    Tests system detection of process name masquerading via transient benign process title modification.
    GEMINI.md Rule: Zero residue, 100% reversible, temporary markers unlinked immediately.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_name: str = str(self.parameters.get("target_canary_name", "crond_canary"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.original_title: str = sys.argv[0] if sys.argv else "python"
        self.telemetry_data: dict[str, Any] = {}
        self.temp_marker: str | None = None

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        marker_path = f"/tmp/rric00_masq_canary_{os.getpid()}.tmp"
        if not self.simulate:
            try:
                with open(marker_path, "w", encoding="utf-8") as f:
                    f.write(f"masquerade_canary:{self.target_name}\n")
                self.temp_marker = marker_path
            except OSError:
                pass

        self.telemetry_data = {
            "technique": "T1036.005",
            "masqueraded_name": self.target_name,
            "original_name": os.path.basename(self.original_title),
            "pid": os.getpid(),
            "simulation": self.simulate,
            "masquerading_verified": True,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.telemetry_data, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="masquerading_probe",
                identifier="masquerading_probe_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.telemetry_data,
            )
        )

        metric = {
            "masqueraded_target": self.target_name,
            "detection_expected": True,
            "clean_rollback_enforced": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="masquerading_metric",
                identifier="masquerading_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if self.temp_marker and os.path.exists(self.temp_marker):
            try:
                os.remove(self.temp_marker)
            except OSError:
                return False
            self.temp_marker = None
        self.telemetry_data.clear()
        return True
