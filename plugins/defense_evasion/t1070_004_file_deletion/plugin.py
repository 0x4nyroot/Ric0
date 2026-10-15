import hashlib
import os
import platform
import time
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class IndicatorRemovalFileDeletion(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1070.004: Indicator Removal on Host: File Deletion.
    Creates a temporary indicator file with known content, records its forensic hash,
    and unlinks it to validate EDR file integrity and file-deletion event telemetry.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.target_dir = self.parameters.get("target_directory", "/tmp")
        self.test_filepath = ""
        self.file_digest = ""
        self.deletion_verified = False

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux" and os.path.isdir(self.target_dir)

    def execute(self) -> str:
        filename = f"rico_indicator_probe_{os.getpid()}_{int(time.time()*1000)}.tmp"
        self.test_filepath = os.path.join(self.target_dir, filename)

        # 1. Create temporary indicator payload
        content = f"rico_artifact_content_{os.getpid()}_{time.time()}\n".encode("utf-8")
        self.file_digest = hashlib.sha256(content).hexdigest()

        try:
            with open(self.test_filepath, "wb") as f:
                f.write(content)

            if not os.path.exists(self.test_filepath):
                return "FAILED"

            # 2. Atomic deletion (Indicator removal)
            os.remove(self.test_filepath)
            self.deletion_verified = not os.path.exists(self.test_filepath)

            return "SUCCESS" if self.deletion_verified else "FAILED"
        except Exception:
            return "ERROR"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        evidence.append(
            EvidenceArtifact(
                artifact_type="file_digest",
                identifier="file_creation_digest",
                sha256=self.file_digest,
                data={
                    "target_filepath": self.test_filepath,
                    "sha256": self.file_digest,
                },
            )
        )

        status_text = f"File {self.test_filepath} deletion verified: {self.deletion_verified}"
        status_digest = hashlib.sha256(status_text.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="file_deletion_verification",
                sha256=status_digest,
                data={
                    "deleted": self.deletion_verified,
                    "target_filepath": self.test_filepath,
                    "status_text": status_text,
                },
            )
        )

        return evidence

    def cleanup(self) -> bool:
        # Guarantee no residual file exists
        if self.test_filepath and os.path.exists(self.test_filepath):
            try:
                os.remove(self.test_filepath)
            except Exception:
                return False

        self.test_filepath = ""
        self.file_digest = ""
        return True
