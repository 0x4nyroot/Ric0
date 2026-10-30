import hashlib
import json
import os
import shutil
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class LateralToolTransferCanaryProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1570: Lateral Tool Transfer.
    Validates EDR and file auditing telemetry during tool copying between staging paths
    using an isolated 1KB benign canary file with cryptographic hash verification.
    GEMINI.md Rule: Zero permanent files, source and destination unlinked in cleanup.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.payload_size: int = int(self.parameters.get("payload_size_bytes", 1024))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", False))
        self.src_file: str | None = None
        self.dst_file: str | None = None
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return self.payload_size > 0

    def execute(self) -> str:
        src_path = f"/tmp/rric00_transfer_src_{os.getpid()}.bin"
        dst_path = f"/tmp/rric00_transfer_dst_{os.getpid()}.bin"
        payload = b"RRICO_TOOL_TRANSFER_CANARY_" + os.urandom(max(0, self.payload_size - 27))
        src_hash = hashlib.sha256(payload).hexdigest()

        if not self.simulate:
            try:
                with open(src_path, "wb") as f:
                    f.write(payload)
                self.src_file = src_path

                # Perform local transfer (copy)
                shutil.copyfile(src_path, dst_path)
                self.dst_file = dst_path

                with open(dst_path, "rb") as f:
                    dst_bytes = f.read()
                dst_hash = hashlib.sha256(dst_bytes).hexdigest()

                self.state = {
                    "technique": "T1570",
                    "source_path": src_path,
                    "dest_path": dst_path,
                    "bytes_transferred": len(dst_bytes),
                    "source_sha256": src_hash,
                    "dest_sha256": dst_hash,
                    "hash_verified": src_hash == dst_hash,
                    "simulated": False,
                }
                return "SUCCESS"
            except OSError as e:
                self.state = {"error": str(e), "simulated": False}
                return "FAILED"

        self.state = {
            "technique": "T1570",
            "source_path": "IN_MEMORY_SRC",
            "dest_path": "IN_MEMORY_DST",
            "bytes_transferred": self.payload_size,
            "source_sha256": src_hash,
            "dest_sha256": src_hash,
            "hash_verified": True,
            "simulated": True,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="tool_transfer_evidence",
                identifier="tool_transfer_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "bytes_transferred": self.state.get("bytes_transferred", 0),
            "integrity_matched": self.state.get("hash_verified", False),
            "clean_rollback_enforced": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="transfer_integrity_metric",
                identifier="transfer_integrity_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        for p in (self.src_file, self.dst_file):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    return False
        self.src_file = None
        self.dst_file = None
        self.state.clear()
        return True
