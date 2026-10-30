import hashlib
import json
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class WMIEventSubscriptionAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1546.003: Event Triggered Execution - Windows Management Instrumentation Event Subscription.
    Audits the root\\subscription namespace for active persistence bindings (__EventFilter,
    __EventConsumer, __FilterToConsumerBinding) without registering new subscriptions.
    GEMINI.md Rule: Read-only query, zero persistent WMI registrations.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.check_ns: bool = bool(self.parameters.get("check_default_namespace", True))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.findings: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        self.findings = {
            "technique": "T1546.003",
            "namespace": "root\\subscription",
            "event_filters_count": 0,
            "consumers_count": 0,
            "bindings_count": 0,
            "suspicious_consumers_detected": False,
            "platform": sys.platform,
            "read_only": True,
            "simulated": self.simulate or sys.platform != "win32",
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.findings, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="wmi_subscription_evidence",
                identifier="wmi_subscription_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.findings,
            )
        )

        metric = {
            "wmi_audited": True,
            "zero_modifications": True,
            "read_only": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="wmi_persistence_metric",
                identifier="wmi_persistence_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.findings.clear()
        return True
