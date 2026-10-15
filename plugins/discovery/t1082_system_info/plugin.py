import hashlib
import os
import platform
import subprocess
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class SystemInfoDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1082: System Information Discovery.
    Validates EDR and audit telemetry detection of host enumeration commands
    including kernel version, CPU info, and OS distribution release details.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.uname_output = ""
        self.cpu_info = ""
        self.os_release = ""

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Host uname enumeration
        res = subprocess.run(
            ["uname", "-s", "-r", "-m"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return "FAILED"
        self.uname_output = res.stdout.strip()

        # 2. Inspect CPU Info if enabled
        if self.parameters.get("inspect_cpu_info", True):
            if os.path.exists("/proc/cpuinfo"):
                try:
                    with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
                        lines = [line.strip() for line in f if "model name" in line or "vendor_id" in line]
                        self.cpu_info = "\n".join(lines[:4])
                except Exception:
                    self.cpu_info = ""

        # 3. Inspect OS Release if enabled
        if self.parameters.get("inspect_os_release", True):
            if os.path.exists("/etc/os-release"):
                try:
                    with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
                        self.os_release = f.read().strip()
                except Exception:
                    self.os_release = ""

        return "SUCCESS"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        if self.uname_output:
            digest = hashlib.sha256(self.uname_output.encode("utf-8")).hexdigest()
            evidence.append(
                EvidenceArtifact(
                    artifact_type="stdout",
                    identifier="uname_enumeration",
                    sha256=digest,
                    data={"output": self.uname_output, "length": len(self.uname_output)},
                )
            )

        if self.cpu_info:
            cpu_digest = hashlib.sha256(self.cpu_info.encode("utf-8")).hexdigest()
            evidence.append(
                EvidenceArtifact(
                    artifact_type="stdout",
                    identifier="cpu_info",
                    sha256=cpu_digest,
                    data={"details": self.cpu_info, "length": len(self.cpu_info)},
                )
            )

        if self.os_release:
            os_digest = hashlib.sha256(self.os_release.encode("utf-8")).hexdigest()
            evidence.append(
                EvidenceArtifact(
                    artifact_type="file_digest",
                    identifier="os_release",
                    sha256=os_digest,
                    data={"path": "/etc/os-release", "length": len(self.os_release)},
                )
            )

        return evidence

    def cleanup(self) -> bool:
        # In-situ read-only cleanup: wipe memory strings
        self.uname_output = ""
        self.cpu_info = ""
        self.os_release = ""
        return True
