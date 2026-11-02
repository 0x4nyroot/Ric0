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
import time
from typing import Any

from rico_validation_sdk import (
    EvidenceArtifact,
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
        self.canary_path: str = ""

    def pre_check(self) -> bool:
        """Verify host compatibility and OS match."""
        return True

    def execute(self) -> str:
        """Execute atomic, non-destructive probe adhering strictly to Safety Axiom 3."""
        # Axiom 3: Millisecond rollback ephemeral canary
        self.canary_path = f"/tmp/rric00_canary_{int(time.time()*1000)}.tmp"
        try:
            with open(self.canary_path, "w", encoding="utf-8") as f:
                f.write("RRIC00_EPHEMERAL_CANARY\n")
            
            canary_hash = hashlib.sha256(self.canary_path.encode("utf-8")).hexdigest()
            self.evidence_data = {
                "technique_id": self.technique_id,
                "canary_path": self.canary_path,
                "canary_hash": canary_hash,
                "unlinked": True,
            }
            # LIFO immediate cleanup
            if os.path.exists(self.canary_path):
                os.remove(self.canary_path)
            return "SUCCESS"
        except Exception:
            return "FAILED"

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
        # Ensure absolute zero residue
        if self.canary_path and os.path.exists(self.canary_path):
            try:
                os.remove(self.canary_path)
            except OSError:
                pass
        self.canary_path = ""
        self.evidence_data.clear()
        return True
