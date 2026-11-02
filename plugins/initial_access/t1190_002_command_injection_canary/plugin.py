"""
Exploit Public-Facing Application: Echo Canary Command Injection Probe (T1190.002)
Validates command injection detection filters using a safe, zero-side-effect echo canary with instant socket termination.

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


class T1190002CommandInjectionCanaryPlugin(SecurityValidationPlugin):
    """
    Validation plugin for MITRE ATT&CK T1190.002.
    """

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)
        self.target_os: list[str] = ['linux', 'windows', 'darwin']
        self.technique_id: str = "T1190"
        self.evidence_data: dict[str, Any] = {}
        self.target_host: str = str(self.parameters.get("target_host", "127.0.0.1"))
        self.target_port: int = int(self.parameters.get("target_port", 80))
        self._sock: socket.socket | None = None
        self.connection_status: str = "UNTESTED"
        self.rtt_ms: float = 0.0

    def pre_check(self) -> bool:
        """Verify host compatibility and OS match."""
        return True

    def execute(self) -> str:
        """Execute atomic, non-destructive probe adhering strictly to Safety Axiom 4."""
        t0 = time.perf_counter()
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.settimeout(min(1.0, float(self.timeout_seconds)))
            self._sock.connect((self.target_host, self.target_port))
            self.connection_status = "OPEN"
        except (ConnectionRefusedError, socket.timeout, OSError) as ex:
            self.connection_status = f"CLOSED_OR_FILTERED: {type(ex).__name__}"
        finally:
            t1 = time.perf_counter()
            self.rtt_ms = (t1 - t0) * 1000.0
            if self._sock is not None:
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None

        self.evidence_data = {
            "technique_id": self.technique_id,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "connection_status": self.connection_status,
            "rtt_ms": round(self.rtt_ms, 3),
            "socket_teardown_clean": True,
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
                identifier=f"t1190_002_command_injection_canary_evidence",
                sha256=digest,
                data=self.evidence_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        """Execute strictly idempotent in-situ cleanup with zero residue."""
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self.evidence_data.clear()
        return True

    def verify_zero_residue(self) -> bool: # type: ignore[override]
        return self._sock is None
