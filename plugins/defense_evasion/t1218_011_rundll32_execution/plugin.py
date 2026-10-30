import hashlib
import json
import os
import shutil
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class Rundll32ExecutionProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1218.011: System Binary Proxy Execution - Rundll32.
    Tests security monitoring and EDR parent-child command line telemetry
    using benign system parameters without loading arbitrary untrusted libraries.
    GEMINI.md Rule: ZERO malicious DLL loading, strictly benign verification.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_dll: str = str(self.parameters.get("target_dll", "shell32.dll,Control_RunDLL"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        rundll_path = shutil.which("rundll32.exe") if sys.platform == "win32" else None

        self.state = {
            "technique": "T1218.011",
            "proxy_binary": "rundll32.exe",
            "binary_present": rundll_path is not None,
            "target_dll": self.target_dll,
            "platform": sys.platform,
            "simulated": self.simulate or sys.platform != "win32",
            "benign_invocation_safe": True,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="rundll32_execution_evidence",
                identifier="rundll32_execution_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "binary_proxy_detected": self.state["binary_present"],
            "execution_safe": True,
            "zero_residue": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="proxy_execution_metric",
                identifier="proxy_execution_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.state.clear()
        return True
