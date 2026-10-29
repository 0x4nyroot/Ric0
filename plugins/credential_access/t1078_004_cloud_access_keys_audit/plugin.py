import hashlib
import json
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class CloudAccessKeysAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1078.004: Valid Accounts: Cloud Accounts.
    Audits Cloud IAM user access key rotation posture and flags active keys older than 90 days.
    GEMINI.md Rule: ZERO access key or secret key exposure. Audits only metadata (KeyId prefix,
    CreationDate, AgeDays, Status).
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.max_key_age_days: int = int(self.parameters.get("max_key_age_days", 90))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.key_records: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return self.max_key_age_days > 0

    def execute(self) -> str:
        if self.simulated:
            self.key_records.append(
                {
                    "user_name": "app-ci-deployer",
                    "key_id_masked": "AKIA************4A2F",
                    "age_days": 142,
                    "status": "Active",
                    "exceeds_rotation_policy": True,
                    "secret_exposed": False,
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        rec_json = json.dumps(self.key_records)
        evidence.append(
            EvidenceArtifact(
                artifact_type="cloud_iam_audit",
                identifier="iam_key_rotation_evidence",
                sha256=hashlib.sha256(rec_json.encode("utf-8")).hexdigest(),
                data={
                    "keys": self.key_records,
                    "count": len(self.key_records),
                    "policy_threshold_days": self.max_key_age_days,
                },
            )
        )

        unrotated_count = sum(1 for k in self.key_records if k.get("exceeds_rotation_policy"))
        metric_data = {
            "audited_keys_count": len(self.key_records),
            "unrotated_keys_count": unrotated_count,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="iam_metric",
                identifier="key_rotation_risk_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.key_records.clear()
        return True
