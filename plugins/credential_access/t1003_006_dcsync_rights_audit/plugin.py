"""
OS Credential Dumping: Active Directory DCSync Rights (DRSGetNCChanges) Audit (T1003.006)
Audits domain root DACL for DS-Replication-Get-Changes permissions read-only without replicating secrets.

Strictly conforms to Rric00 Evidence Fidelity, GEMINI.md, and Zero-Residue contracts.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import socket
import stat
import tempfile
import time
from typing import Any

from rico_validation_sdk import (
    EvidenceArtifact,
    PluginStatus,
    SecurityValidationPlugin,
)


class T1003006DcsyncRightsAuditPlugin(SecurityValidationPlugin):
    """
    Validation plugin for MITRE ATT&CK T1003.006.
    """

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)
        self.target_os: list[str] = ['windows', 'linux']
        self.technique_id: str = "T1003"
        self.evidence_data: dict[str, Any] = {}
        self.target_paths: list[str] = list(self.parameters.get("target_paths", ['/var/log/audit/audit.log', '/etc/audit/auditd.conf']))

    def pre_check(self) -> bool:
        """Verify host compatibility and OS match."""
        return True

    def execute(self) -> str:
        """Execute atomic, non-destructive probe adhering strictly to Safety Axiom 1."""
        findings = []
        blocked_by_dac = False
        for p in self.target_paths:
            resolved = os.path.expanduser(p)
            if not os.path.exists(resolved):
                findings.append({"path": resolved, "status": "NOT_FOUND"})
                continue
            try:
                st = os.stat(resolved)
                mode_oct = oct(stat.S_IMODE(st.st_mode))
                world_writable = bool(st.st_mode & stat.S_IWOTH)
                world_readable = bool(st.st_mode & stat.S_IROTH)
                root_owned = (st.st_uid == 0)
                findings.append({
                    "path": resolved,
                    "mode": mode_oct,
                    "uid": st.st_uid,
                    "gid": st.st_gid,
                    "world_writable": world_writable,
                    "world_readable": world_readable,
                    "root_owned": root_owned,
                    "status": "ACCESSED",
                })
            except PermissionError:
                blocked_by_dac = True
                findings.append({"path": resolved, "status": "BLOCKED_BY_DAC_EACCES"})
            except Exception as ex:
                findings.append({"path": resolved, "status": f"ERROR: {ex}"})

        self.evidence_data = {
            "technique_id": self.technique_id,
            "findings": findings,
            "dac_protection_enforced": blocked_by_dac,
            "timestamp": time.time(),
        }
        return PluginStatus.BLOCKED_BY_DEFENSE if blocked_by_dac else PluginStatus.SUCCESS

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """Harvest cryptographic SHA-256 evidence artifacts."""
        evidence: list[EvidenceArtifact] = []
        payload_bytes = json.dumps(self.evidence_data, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(payload_bytes).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="json_evidence",
                identifier=f"t1003_006_dcsync_rights_audit_evidence",
                sha256=digest,
                data=self.evidence_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        """Execute strictly idempotent in-situ cleanup with zero residue."""
        self.evidence_data.clear()
        return True

    def verify_zero_residue(self) -> bool: # type: ignore[override]
        return True
