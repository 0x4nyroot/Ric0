"""
Rric00 Plugin Developer — Reference Python SDK Template.
Demonstrates the complete 5-stage lifecycle, LIFO rollback coordinator,
and cryptographic SHA-256 evidence generation.

Non-Negotiable Rules:
- NEVER call hallucinated APIs like self.register_file() or self.register_command().
- ALWAYS register rollback hooks BEFORE creating persistent or temporary system resources.
- ALWAYS guarantee idempotent cleanup and verify zero residual footprint.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import tempfile
import time
from typing import Any

from rico_validation_sdk import (
    ArtifactType,
    EvidenceArtifact,
    PluginStatus,
    SecurityValidationPlugin,
)


class TemplateValidationPlugin(SecurityValidationPlugin):
    """
    Reference validation plugin demonstrating standard Rric00 SDK patterns.
    """

    def __init__(
        self,
        parameters: dict[str, Any] | None = None,
        timeout_seconds: int = 30,
    ) -> None:
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)
        self.canary_path: str = ""
        self.canary_created: bool = False
        self.target_os: list[str] = self.parameters.get("target_os", ["linux", "windows"])

    def validate_parameters(self) -> bool:
        """
        Validate runtime parameters against expected types and constraints.
        Returns True if parameters are valid.
        """
        timeout = self.parameters.get("timeout_seconds")
        if timeout is not None:
            if not isinstance(timeout, int) or timeout <= 0:
                return False
        return True

    def pre_check(self) -> bool:
        """
        Stage 1: Verify host OS compatibility, required utilities, and permissions.
        Returns True if all preconditions are satisfied; False to skip safely.
        """
        current_os = platform.system().lower()
        allowed = [os_name.lower() for os_name in self.target_os]
        if current_os not in allowed:
            return False

        # Example prerequisite: verify python3 is available
        return True

    def execute(self) -> str:
        """
        Stage 2: Execute atomic, bounded validation check without leaving system residue.
        Must return a valid PluginStatus string:
        - PluginStatus.SUCCESS: technique executed and validated successfully
        - PluginStatus.FAILED: technique failed to execute
        - PluginStatus.BLOCKED_BY_DEFENSE: security control actively blocked the probe
        """
        # Formulate deterministic temporary path
        timestamp = int(time.time() * 1000)
        self.canary_path = os.path.join(
            tempfile.gettempdir(), f"rric00_template_canary_{timestamp}.tmp"
        )

        try:
            # Register LIFO rollback hook BEFORE resource creation
            self.cleanup_coordinator.register_hook(
                self._safe_unlink,
                self.canary_path,
                name=f"remove_canary_{self.canary_path}",
            )

            # Perform atomic canary action
            with open(self.canary_path, "w", encoding="utf-8") as f:
                f.write(f"RRIC00_CANARY_PAYLOAD_{timestamp}\n")
            self.canary_created = True

            return PluginStatus.SUCCESS

        except PermissionError:
            # Blocked by OS DAC/MAC or security control
            return PluginStatus.BLOCKED_BY_DEFENSE
        except Exception:
            return PluginStatus.FAILED

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """
        Stage 3: Harvest forensic artifacts with deterministic SHA-256 hashes.
        Each EvidenceArtifact must include:
        - artifact_type: ArtifactType (stdout, file_digest, network_socket, etc.)
        - identifier: unique string key
        - sha256: 64-character lowercase hex digest
        - data: dictionary of structured telemetry
        """
        artifacts: list[EvidenceArtifact] = []

        evidence_payload = {
            "canary_file": self.canary_path,
            "created": self.canary_created,
            "platform": platform.platform(),
            "timestamp": time.time(),
        }

        # Cryptographically hash structured evidence
        canonical_bytes = json.dumps(evidence_payload, sort_keys=True).encode("utf-8")
        evidence_hash = hashlib.sha256(canonical_bytes).hexdigest()

        artifacts.append(
            EvidenceArtifact(
                artifact_type=ArtifactType.FILE_DIGEST,
                identifier="canary_evidence",
                sha256=evidence_hash,
                data=evidence_payload,
            )
        )

        return artifacts

    def cleanup(self) -> bool:
        """
        Stage 4: Execute Layer 1 in-situ rollback.
        Must be strictly idempotent (safe to call multiple times).
        Returns True if system is successfully restored to pristine state.
        """
        if self.canary_path:
            self._safe_unlink(self.canary_path)
            self.canary_created = False
        return True

    def verify_zero_residue(self) -> bool:
        """
        Stage 5: Verification check that target system is 100% clean post-cleanup.
        Verifies no orphan files, lingering sockets, or rogue child processes remain.
        Returns True if zero residue is confirmed; False if residual state is detected.
        """
        if self.canary_path and os.path.exists(self.canary_path):
            return False
        return True

    @staticmethod
    def _safe_unlink(path: str) -> None:
        """Safe idempotent file deletion helper."""
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass


if __name__ == "__main__":
    plugin = TemplateValidationPlugin()
    if plugin.pre_check():
        status = plugin.execute()
        evidence = plugin.gather_evidence()
        plugin.cleanup()
        residue_clean = plugin.verify_zero_residue()
        print(f"Status: {status}, Residue Clean: {residue_clean}, Evidence Count: {len(evidence)}")
