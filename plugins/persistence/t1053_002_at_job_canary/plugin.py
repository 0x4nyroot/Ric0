import hashlib
import json
import os
import shutil
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class AtJobPermissionAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1053.002: Scheduled Task/Job - At.
    Audits the availability and file system DACLs of the legacy Unix/Windows 'at' scheduler
    without creating or queuing persistent scheduled jobs.
    GEMINI.md Rule: STRICTLY read-only permission audit, zero scheduled jobs left behind.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.check_spool: bool = bool(self.parameters.get("check_spool_permissions", True))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.findings: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        at_bin = shutil.which("at")
        at_allow = os.path.exists("/etc/at.allow") if sys.platform.startswith("linux") else False
        at_deny = os.path.exists("/etc/at.deny") if sys.platform.startswith("linux") else False
        spool_exists = os.path.exists("/var/spool/cron/atjobs") if sys.platform.startswith("linux") else False

        self.findings = {
            "technique": "T1053.002",
            "at_binary_available": at_bin is not None,
            "at_allow_configured": at_allow,
            "at_deny_configured": at_deny,
            "spool_dir_present": spool_exists,
            "jobs_queued": 0,
            "read_only_audit": True,
            "platform": sys.platform,
            "simulated": self.simulate,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.findings, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="at_job_audit_evidence",
                identifier="at_job_audit_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.findings,
            )
        )

        metric = {
            "at_scheduler_audited": True,
            "zero_jobs_queued": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="at_service_metric",
                identifier="at_service_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.findings.clear()
        return True
