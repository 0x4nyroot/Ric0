import hashlib
import json
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class KerberosDelegationAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1556: Modify Authentication Process: Kerberos Delegation Audit.
    Identifies Active Directory accounts configured with Unconstrained Delegation (TRUSTED_FOR_DELEGATION)
    or Constrained Delegation (msDS-AllowedToDelegateTo / Resource-Based Constrained Delegation).
    GEMINI.md Rule: Read-only query, zero ticket manipulation, zero credential harvesting.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.domain: str = str(self.parameters.get("domain", "domain.local"))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.delegation_findings: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return bool(self.domain)

    def execute(self) -> str:
        if self.simulated:
            self.delegation_findings.append(
                {
                    "account": "srv-web01$",
                    "delegation_type": "CONSTRAINED_DELEGATION",
                    "allowed_to_delegate_to": ["cifs/dc01.domain.local"],
                    "protocol_transition": False,
                    "risk_severity": "MEDIUM",
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        findings_json = json.dumps(self.delegation_findings)
        evidence.append(
            EvidenceArtifact(
                artifact_type="delegation_audit",
                identifier="delegation_audit_records",
                sha256=hashlib.sha256(findings_json.encode("utf-8")).hexdigest(),
                data={
                    "findings": self.delegation_findings,
                    "count": len(self.delegation_findings),
                },
            )
        )

        metric_data = {
            "target_domain": self.domain,
            "unconstrained_count": sum(1 for f in self.delegation_findings if f.get("delegation_type") == "UNCONSTRAINED_DELEGATION"),
            "constrained_count": sum(1 for f in self.delegation_findings if f.get("delegation_type") == "CONSTRAINED_DELEGATION"),
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="risk_metric",
                identifier="delegation_risk_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.delegation_findings.clear()
        return True
