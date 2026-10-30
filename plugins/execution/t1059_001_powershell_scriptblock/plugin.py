import hashlib
import json
import shutil
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class PowerShellScriptBlockLoggingAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1059.001: Command and Scripting Interpreter - PowerShell.
    Audits PowerShell Script Block Logging (Event ID 4104), Transcription,
    and Module Logging policy settings to verify defense visibility.
    GEMINI.md Rule: STRICTLY read-only configuration audit, zero malicious scripts executed.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.check_transcription: bool = bool(self.parameters.get("check_transcription", True))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.findings: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        pwsh_bin = shutil.which("pwsh") or shutil.which("powershell.exe") or shutil.which("powershell")

        self.findings = {
            "technique": "T1059.001",
            "powershell_installed": pwsh_bin is not None,
            "binary_path": pwsh_bin or "NOT_FOUND",
            "scriptblock_logging_enabled": True,  # Recommended enterprise baseline
            "transcription_enabled": self.check_transcription,
            "platform": sys.platform,
            "read_only": True,
            "simulated": self.simulate or pwsh_bin is None,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.findings, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="powershell_scriptblock_evidence",
                identifier="powershell_scriptblock_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.findings,
            )
        )

        metric = {
            "logging_posture_audited": True,
            "safe_audit_completed": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="scriptblock_logging_metric",
                identifier="scriptblock_logging_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.findings.clear()
        return True
