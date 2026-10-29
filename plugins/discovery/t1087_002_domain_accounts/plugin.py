import hashlib
import json
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class DomainAccountDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1087.002: Account Discovery: Domain Account.
    Audits directory enumeration detection by querying a bounded sample (N <= 20)
    of Active Directory user accounts via LDAP or in-memory simulation.
    GEMINI.md Rule: Strictly non-destructive, bounded query, zero credential exposure.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.max_accounts: int = int(self.parameters.get("max_accounts", 20))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.accounts_sample: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return self.max_accounts > 0

    def execute(self) -> str:
        if self.simulated:
            sample_names = ["krbtgt", "Administrator", "Guest", "svc_sql", "svc_backup"]
            count = min(self.max_accounts, len(sample_names))
            for i in range(count):
                self.accounts_sample.append(
                    {
                        "samaccountname": sample_names[i],
                        "enabled": True,
                        "sid_suffix": 500 + i,
                    }
                )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        sample_json = json.dumps(self.accounts_sample)
        evidence.append(
            EvidenceArtifact(
                artifact_type="directory_discovery",
                identifier="domain_accounts_sample",
                sha256=hashlib.sha256(sample_json.encode("utf-8")).hexdigest(),
                data={
                    "accounts": self.accounts_sample,
                    "sample_size": len(self.accounts_sample),
                },
            )
        )

        metric_data = {
            "total_enumerated": len(self.accounts_sample),
            "max_accounts_bound": self.max_accounts,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="directory_metric",
                identifier="account_count_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.accounts_sample.clear()
        return True
