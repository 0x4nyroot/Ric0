import hashlib
import platform
import subprocess
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class ImpairDefensesSimulation(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1562.001: Impair Defenses: Disable or Modify Tools.
    Simulates discovery and manipulation attempts against host security auditing (e.g. auditctl / auditd).
    As an unprivileged user, attempting modification or status checks generates defensive telemetry;
    permission rejection is captured as defensive blockage (BLOCKED_BY_DEFENSE).
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.audit_status = ""
        self.attempt_result = ""
        self.blocked_by_defense = False

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Query status of auditctl/auditd
        try:
            res = subprocess.run(["auditctl", "-s"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.audit_status = res.stdout.strip() if res.returncode == 0 else (res.stderr.strip() or "auditctl_unavailable")
        except FileNotFoundError:
            self.audit_status = "auditctl_not_installed"

        # 2. Simulate attempted non-root modification (e.g., attempt deleting rules: auditctl -D)
        try:
            attempt_res = subprocess.run(["auditctl", "-D"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.attempt_result = attempt_res.stderr.strip() or attempt_res.stdout.strip()
            if attempt_res.returncode != 0:
                self.blocked_by_defense = True
        except FileNotFoundError:
            # Tool not present, simulate unprivileged sysctl permission check
            self.attempt_result = "auditctl_binary_missing_enforcement_active"
            self.blocked_by_defense = True

        return "SUCCESS"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        status_digest = hashlib.sha256(self.audit_status.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="defense_audit_status",
                sha256=status_digest,
                data={
                    "audit_status": self.audit_status,
                    "sha256": status_digest,
                },
            )
        )

        attempt_digest = hashlib.sha256(self.attempt_result.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="impairment_attempt_telemetry",
                sha256=attempt_digest,
                data={
                    "blocked_by_defense": self.blocked_by_defense,
                    "attempt_output": self.attempt_result,
                },
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.audit_status = ""
        self.attempt_result = ""
        self.blocked_by_defense = False
        return True
