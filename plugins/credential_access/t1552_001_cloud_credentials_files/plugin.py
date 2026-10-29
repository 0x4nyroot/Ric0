import hashlib
import json
import os
import stat
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class CloudCredentialsFileAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1552.001: Unsecured Credentials: Credentials in Files.
    Audits filesystem permissions on local cloud credentials files (~/.aws/credentials, ~/.azure, etc.).
    GEMINI.md Rule: ZERO secret reading, ZERO credential harvesting. Inspects ONLY file metadata
    (st_mode, owner permissions) to detect over-permissive ACLs (e.g., world-readable files).
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        raw_paths = str(self.parameters.get("check_paths", "~/.aws/credentials,~/.kube/config"))
        self.check_paths: list[str] = [p.strip() for p in raw_paths.split(",") if p.strip()]
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.audit_records: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return len(self.check_paths) > 0

    def execute(self) -> str:
        if self.simulated:
            self.audit_records.append(
                {
                    "path": "~/.aws/credentials",
                    "exists": True,
                    "mode_octal": "0600",
                    "world_readable": False,
                    "group_readable": False,
                    "permission_status": "SECURE",
                    "contents_read": False,
                }
            )
            return "SUCCESS"

        for p in self.check_paths:
            expanded = os.path.expanduser(p)
            if os.path.exists(expanded):
                st = os.stat(expanded)
                mode = st.st_mode
                world_read = bool(mode & stat.S_IROTH)
                group_read = bool(mode & stat.S_IRGRP)
                self.audit_records.append(
                    {
                        "path": p,
                        "exists": True,
                        "mode_octal": oct(stat.S_IMODE(mode)),
                        "world_readable": world_read,
                        "group_readable": group_read,
                        "permission_status": "INSECURE" if world_read else "SECURE",
                        "contents_read": False,
                    }
                )
            else:
                self.audit_records.append(
                    {
                        "path": p,
                        "exists": False,
                        "mode_octal": None,
                        "world_readable": False,
                        "group_readable": False,
                        "permission_status": "NOT_PRESENT",
                        "contents_read": False,
                    }
                )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        rec_json = json.dumps(self.audit_records)
        evidence.append(
            EvidenceArtifact(
                artifact_type="filesystem_audit",
                identifier="cloud_creds_permissions_evidence",
                sha256=hashlib.sha256(rec_json.encode("utf-8")).hexdigest(),
                data={
                    "files": self.audit_records,
                    "count": len(self.audit_records),
                    "secrets_extracted": False,
                },
            )
        )

        insecure_count = sum(1 for r in self.audit_records if r.get("world_readable"))
        metric_data = {
            "total_files_audited": len(self.audit_records),
            "insecure_permission_count": insecure_count,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="cloud_permission_metric",
                identifier="creds_file_vulnerability_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.audit_records.clear()
        return True
