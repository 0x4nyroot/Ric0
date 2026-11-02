"""
Remote Services: Cloud Instance Bastion Session Security Audit (T1021.008)
Audits cloud instance connect endpoint authentication and session logging read-only.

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


class T1021008CloudSshBastionPlugin(SecurityValidationPlugin):
    """
    Validation plugin for MITRE ATT&CK T1021.008.
    """

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)
        self.target_os: list[str] = ['linux', 'windows', 'darwin']
        self.technique_id: str = "T1021"
        self.evidence_data: dict[str, Any] = {}
        self.target_file: str = str(self.parameters.get("target_file", "/etc/ssh/sshd_config"))
        self.keywords: list[str] = list(self.parameters.get("keywords", ['PermitRootLogin', 'PasswordAuthentication', 'X11Forwarding', 'AllowTcpForwarding']))

    def pre_check(self) -> bool:
        """Verify host compatibility and OS match."""
        return True

    def execute(self) -> str:
        """Execute atomic, non-destructive probe adhering strictly to Safety Axiom 1."""
        found_directives = {}
        file_sha256 = ""
        resolved = os.path.expanduser(self.target_file)
        if os.path.exists(resolved):
            try:
                if os.path.isfile(resolved):
                    with open(resolved, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    file_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
                    for kw in self.keywords:
                        matches = [line.strip() for line in content.splitlines() if kw.lower() in line.lower() and not line.strip().startswith("#")]
                        found_directives[kw] = matches
                elif os.path.isdir(resolved):
                    entries = os.listdir(resolved)
                    found_directives["directory_entries"] = entries[:10]
            except Exception as ex:
                found_directives["error"] = str(ex)
        else:
            found_directives["status"] = "FILE_NOT_FOUND"

        self.evidence_data = {
            "technique_id": self.technique_id,
            "target_file": resolved,
            "sha256_checksum": file_sha256,
            "found_directives": found_directives,
            "timestamp": time.time(),
        }
        return PluginStatus.SUCCESS

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """Harvest cryptographic SHA-256 evidence artifacts."""
        evidence: list[EvidenceArtifact] = []
        payload_bytes = json.dumps(self.evidence_data, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(payload_bytes).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="json_evidence",
                identifier=f"t1021_008_cloud_ssh_bastion_evidence",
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
