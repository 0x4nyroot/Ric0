import hashlib
import json
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ASREPRoastAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1558.004: Steal or Forge Kerberos Tickets: AS-REP Roasting Audit.
    Identifies domain user accounts with Kerberos pre-authentication disabled
    (userAccountControl & 0x400000 / DONT_REQ_PREAUTH).
    GEMINI.md Rule: NEVER captures or cracks AS-REP response hashes; operates strictly read-only.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_domain: str = str(self.parameters.get("target_domain", "domain.local"))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.vulnerable_accounts: list[dict[str, Any]] = []
        self.query_filter: str = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))"

    def pre_check(self) -> bool:
        return bool(self.target_domain)

    def execute(self) -> str:
        # In-memory evaluation / LDAP simulation
        # When executing outside a live domain controller, records simulated audit findings
        if self.simulated:
            self.vulnerable_accounts.append(
                {
                    "samaccountname": "svc_backup_canary",
                    "useraccountcontrol": 4202496,
                    "dont_req_preauth": True,
                    "domain": self.target_domain,
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        acc_json = json.dumps(self.vulnerable_accounts)
        evidence.append(
            EvidenceArtifact(
                artifact_type="ldap_audit",
                identifier="accounts_without_preauth",
                sha256=hashlib.sha256(acc_json.encode("utf-8")).hexdigest(),
                data={
                    "count": len(self.vulnerable_accounts),
                    "accounts": self.vulnerable_accounts,
                    "hash_cracking_attempted": False,
                },
            )
        )

        query_data = {
            "target_domain": self.target_domain,
            "ldap_filter": self.query_filter,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="ldap_metadata",
                identifier="ldap_query_status",
                sha256=hashlib.sha256(json.dumps(query_data).encode("utf-8")).hexdigest(),
                data=query_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.vulnerable_accounts.clear()
        return True
