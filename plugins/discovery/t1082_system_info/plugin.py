import hashlib
import platform
import subprocess
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class SystemInfoDiscovery(SecurityValidationPlugin):
    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.uname_output = ""

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        res = subprocess.run(
            ["uname", "-s", "-r", "-m"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        self.uname_output = res.stdout.strip()
        return "SUCCESS" if res.returncode == 0 else "FAILED"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        digest = hashlib.sha256(self.uname_output.encode("utf-8")).hexdigest()
        return [
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="uname_enumeration",
                sha256=digest,
                data={"output": self.uname_output, "length": len(self.uname_output)},
            )
        ]

    def cleanup(self) -> bool:
        self.uname_output = ""
        return True
