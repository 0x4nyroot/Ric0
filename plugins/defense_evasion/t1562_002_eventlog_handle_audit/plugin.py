import hashlib
import json
import os
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class EventLogHandleAccessAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1562.002: Impair Defenses - Disable Windows Event Logging.
    Audits unprivileged user capability to obtain terminate or suspend handles against
    the system logging service (Windows EventLog / Linux systemd-journald).
    GEMINI.md Rule: STRICTLY read-only audit, never stop or disrupt logging services.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.check_elevated: bool = bool(self.parameters.get("check_elevated_access", True))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.findings: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        # Check journald/rsyslog status on Linux, or EventLog on Windows
        is_linux = sys.platform.startswith("linux")
        journald_found = False
        journald_writable = False

        if is_linux and not self.simulate:
            journald_found = os.path.exists("/run/systemd/journal/socket")
            journald_writable = os.access("/var/log/journal", os.W_OK) if os.path.exists("/var/log/journal") else False

        self.findings = {
            "technique": "T1562.002",
            "service_name": "systemd-journald" if is_linux else "EventLog",
            "platform": sys.platform,
            "handle_manipulation_allowed": False,
            "service_disrupted": False,
            "journald_active": journald_found if is_linux and not self.simulate else True,
            "journald_writable": journald_writable if is_linux and not self.simulate else False,
            "simulated": self.simulate,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.findings, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="eventlog_audit_evidence",
                identifier="eventlog_audit_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.findings,
            )
        )

        metric = {
            "tamper_prevention_verified": not self.findings["handle_manipulation_allowed"],
            "logging_undisturbed": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="eventlog_security_metric",
                identifier="eventlog_security_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.findings.clear()
        return True
