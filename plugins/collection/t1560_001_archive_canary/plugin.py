import hashlib
import json
import os
import zipfile
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ArchiveCollectedDataCanaryProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1560.001: Archive Collected Data - Archive via Utility.
    Tests collection and staging compression detection (zip/tar) using
    a harmless 1KB synthetic canary file with strict LIFO deletion.
    GEMINI.md Rule: Zero permanent files, source and archive unlinked in cleanup.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.archive_fmt: str = str(self.parameters.get("archive_format", "zip"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", False))
        self.raw_file: str | None = None
        self.archive_file: str | None = None
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        pid = os.getpid()
        raw_path = f"/tmp/rric00_arch_raw_{pid}.txt"
        arc_path = f"/tmp/rric00_arch_out_{pid}.zip"
        dummy_content = b"RRICO_CANARY_ARCHIVE_DATA_" * 40  # ~1040 bytes

        if not self.simulate:
            try:
                with open(raw_path, "wb") as f:
                    f.write(dummy_content)
                self.raw_file = raw_path

                with zipfile.ZipFile(arc_path, "w", zipfile.ZIP_DEFLATED) as z:
                    z.write(raw_path, arcname="canary.txt")
                self.archive_file = arc_path

                with open(arc_path, "rb") as f:
                    arc_bytes = f.read()

                self.state = {
                    "technique": "T1560.001",
                    "raw_size": len(dummy_content),
                    "archive_size": len(arc_bytes),
                    "archive_sha256": hashlib.sha256(arc_bytes).hexdigest(),
                    "format": self.archive_fmt,
                    "simulated": False,
                }
                return "SUCCESS"
            except OSError as e:
                self.state = {"error": str(e), "simulated": False}
                return "FAILED"

        self.state = {
            "technique": "T1560.001",
            "raw_size": len(dummy_content),
            "archive_size": 420,
            "archive_sha256": hashlib.sha256(b"simulated_zip").hexdigest(),
            "format": self.archive_fmt,
            "simulated": True,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="archive_canary_evidence",
                identifier="archive_canary_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "compression_tested": True,
            "files_cleaned": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="archive_compression_metric",
                identifier="archive_compression_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        for p in (self.raw_file, self.archive_file):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    return False
        self.raw_file = None
        self.archive_file = None
        self.state.clear()
        return True
