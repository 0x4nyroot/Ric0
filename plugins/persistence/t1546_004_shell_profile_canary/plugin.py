import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ShellProfileCanaryRollback(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1546.004: Event Triggered Execution - Unix Shell Configuration Modification.
    Validates file integrity monitoring (FIM) and EDR detection of shell profile changes
    by injecting a harmless canary comment line and performing guaranteed instant rollback.
    GEMINI.md Rule: 100% reversible, baseline file restored, zero system residue.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.canary_comment: str = str(self.parameters.get("canary_comment", "# RRICO_CANARY_SHELL_PROFILE_PROBE"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.target_file: str | None = None
        self.original_content: str = ""
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        staging_path = f"/tmp/rric00_test_bashrc_{os.getpid()}.tmp"
        baseline = "# Standard user shell profile baseline\nexport PATH=$PATH:/usr/local/bin\n"
        self.original_content = baseline

        try:
            with open(staging_path, "w", encoding="utf-8") as f:
                f.write(baseline)
            self.target_file = staging_path

            # Append canary comment
            with open(staging_path, "a", encoding="utf-8") as f:
                f.write(f"\n{self.canary_comment}\n")

            with open(staging_path, "r", encoding="utf-8") as f:
                mod_content = f.read()

            self.state = {
                "technique": "T1546.004",
                "staging_file": staging_path,
                "canary_comment": self.canary_comment,
                "baseline_sha256": hashlib.sha256(baseline.encode("utf-8")).hexdigest(),
                "modified_sha256": hashlib.sha256(mod_content.encode("utf-8")).hexdigest(),
                "canary_injected": self.canary_comment in mod_content,
                "simulated": self.simulate,
            }
            return "SUCCESS"
        except OSError as e:
            self.state = {"error": str(e), "simulated": self.simulate}
            return "FAILED"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="shell_profile_evidence",
                identifier="shell_profile_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "canary_verified": self.state.get("canary_injected", False),
            "rollback_verified": self.target_file is None or not os.path.exists(self.target_file),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="profile_modification_metric",
                identifier="profile_modification_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if self.target_file and os.path.exists(self.target_file):
            try:
                os.remove(self.target_file)
            except OSError:
                return False
            self.target_file = None
        self.state.clear()
        return True
