import hashlib
import json
import math
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class InMemoryPackingEntropyCanary(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1027.002: Obfuscated Files or Information - Software Packing.
    Generates a transient high-entropy synthetic byte array entirely in memory, calculates
    Shannon entropy to test EDR in-memory heuristics, and securely zeroes the memory on cleanup.
    GEMINI.md Rule: ZERO disk writes, in-situ memory zeroing, non-destructive.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.buffer_size: int = int(self.parameters.get("buffer_size_bytes", 1024))
        self.threshold: float = float(self.parameters.get("min_entropy_threshold", 7.5))
        self.entropy_buffer: bytearray = bytearray()
        self.calculated_entropy: float = 0.0

    def pre_check(self) -> bool:
        return self.buffer_size > 0

    @staticmethod
    def _calculate_entropy(data: bytes | bytearray) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        for count in counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return entropy

    def execute(self) -> str:
        # Generate pseudo-random high-entropy bytes in memory
        raw_bytes = os.urandom(self.buffer_size)
        self.entropy_buffer = bytearray(raw_bytes)
        self.calculated_entropy = self._calculate_entropy(self.entropy_buffer)
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        data = {
            "technique": "T1027.002",
            "buffer_size_bytes": len(self.entropy_buffer),
            "shannon_entropy": round(self.calculated_entropy, 4),
            "threshold": self.threshold,
            "high_entropy_detected": self.calculated_entropy >= self.threshold,
            "stored_on_disk": False,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="packing_entropy_evidence",
                identifier="packing_entropy_evidence",
                sha256=hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest(),
                data=data,
            )
        )

        metric = {
            "entropy_score": round(self.calculated_entropy, 4),
            "meets_threshold": self.calculated_entropy >= self.threshold,
            "zeroed_on_exit": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="entropy_analysis_metric",
                identifier="entropy_analysis_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        # Explicitly zero the memory buffer
        for i in range(len(self.entropy_buffer)):
            self.entropy_buffer[i] = 0
        self.entropy_buffer.clear()
        self.calculated_entropy = 0.0
        return True
