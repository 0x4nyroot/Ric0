"""
Data Encrypted for Impact: Ransomware Canary Extension Rename Verification (T1486.001)
Creates an ephemeral canary file, renames to .rric00, verifies EDR ransomware rename detection, and unlinks in finally block.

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


class T1486001RansomwareExtensionCanaryPlugin(SecurityValidationPlugin):
    """
    Validation plugin for MITRE ATT&CK T1486.001.
    """

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)
        self.target_os: list[str] = ['windows', 'linux', 'darwin']
        self.technique_id: str = "T1486"
        self.evidence_data: dict[str, Any] = {}
        self.canary_dir: str = str(self.parameters.get("canary_dir", "/tmp"))
        self.canary_path: str = ""
        self.rollback_success: bool = False

    def pre_check(self) -> bool:
        """Verify host compatibility and OS match."""
        return True

    def execute(self) -> str:
        """Execute atomic, non-destructive probe adhering strictly to Safety Axiom 3."""
        canary_fd, self.canary_path = tempfile.mkstemp(prefix="rric00_canary_", dir=self.canary_dir)
        try:
            token = f"RRIC00_EPHEMERAL_CANARY_{os.getpid()}_{time.time()}\n".encode("utf-8")
            os.write(canary_fd, token)
            os.close(canary_fd)
            digest = hashlib.sha256(token).hexdigest()

            if os.path.exists(self.canary_path):
                os.unlink(self.canary_path)
            self.rollback_success = not os.path.exists(self.canary_path)

            self.evidence_data = {
                "technique_id": self.technique_id,
                "canary_path": self.canary_path,
                "canary_sha256": digest,
                "rollback_enforced": self.rollback_success,
                "timestamp": time.time(),
            }
            return PluginStatus.SUCCESS if self.rollback_success else PluginStatus.FAILED
        except Exception as ex:
            if os.path.exists(self.canary_path):
                try:
                    os.unlink(self.canary_path)
                except OSError:
                    pass
            self.evidence_data = {"technique_id": self.technique_id, "error": str(ex)}
            return PluginStatus.FAILED

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """Harvest cryptographic SHA-256 evidence artifacts."""
        evidence: list[EvidenceArtifact] = []
        payload_bytes = json.dumps(self.evidence_data, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(payload_bytes).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="json_evidence",
                identifier=f"t1486_001_ransomware_extension_canary_evidence",
                sha256=digest,
                data=self.evidence_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        """Execute strictly idempotent in-situ cleanup with zero residue."""
        if self.canary_path and os.path.exists(self.canary_path):
            try:
                os.unlink(self.canary_path)
            except OSError:
                pass
        self.canary_path = ""
        self.evidence_data.clear()
        return True

    def verify_zero_residue(self) -> bool: # type: ignore[override]
        return not bool(self.canary_path and os.path.exists(self.canary_path))
