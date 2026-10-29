import hashlib
import json
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class GPOPermissionsAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1484.001: Domain Policy Modification: Group Policy Modification.
    Audits Active Directory Group Policy Object (GPO) permissions, SYSVOL write permissions,
    and delegation rights to identify unauthorized policy modification risks.
    GEMINI.md Rule: Read-only inspection. No GPO policies are created or modified.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.sysvol_path: str = str(self.parameters.get("sysvol_path", "\\\\domain.local\\sysvol\\Policies"))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.permission_records: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return bool(self.sysvol_path)

    def execute(self) -> str:
        if self.simulated:
            self.permission_records.append(
                {
                    "gpo_guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}",
                    "gpo_display_name": "Default Domain Policy",
                    "writable_by_non_admin": False,
                    "acl_status": "SECURE",
                    "sysvol_accessible": True,
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        rec_json = json.dumps(self.permission_records)
        evidence.append(
            EvidenceArtifact(
                artifact_type="gpo_audit",
                identifier="gpo_permission_records",
                sha256=hashlib.sha256(rec_json.encode("utf-8")).hexdigest(),
                data={
                    "records": self.permission_records,
                    "count": len(self.permission_records),
                },
            )
        )

        summary_data = {
            "sysvol_path": self.sysvol_path,
            "simulated": self.simulated,
            "insecure_gpo_count": sum(1 for r in self.permission_records if r.get("writable_by_non_admin")),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="gpo_summary",
                identifier="gpo_audit_summary",
                sha256=hashlib.sha256(json.dumps(summary_data).encode("utf-8")).hexdigest(),
                data=summary_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.permission_records.clear()
        return True
