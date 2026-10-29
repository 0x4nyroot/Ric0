import hashlib
import json
import os
import platform
import re
import shutil
import stat
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class KernelVulnerabilityAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1068: Exploitation for Privilege Escalation / Kernel Vulnerability Audit.
    Evaluates host kernel version and binary patch levels against known elevation vectors:
    - Dirty Pipe (CVE-2022-0847): Linux kernels 5.8 to 5.16.10
    - PwnKit (CVE-2021-4034): SUID pkexec vulnerability
    GEMINI.md Rule: NEVER runs kernel exploitation payloads; collects passive configuration telemetry only.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.kernel_release: str = ""
        self.kernel_version: str = ""
        self.os_type: str = ""
        self.vuln_indicators: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return platform.system().lower() in ("linux", "windows")

    def _parse_linux_kernel_version(self, release_str: str) -> tuple[int, int, int]:
        m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", release_str)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3)) if m.group(3) else 0
            return (major, minor, patch)
        return (0, 0, 0)

    def execute(self) -> str:
        self.os_type = platform.system()
        self.kernel_release = platform.release()
        self.kernel_version = platform.version()

        if self.os_type.lower() == "linux":
            major, minor, patch = self._parse_linux_kernel_version(self.kernel_release)

            # 1. Dirty Pipe (CVE-2022-0847): 5.8 <= version < 5.16.11
            if self.parameters.get("check_dirty_pipe", True):
                is_dirty_pipe_candidate = False
                if (major == 5 and minor >= 8) and ((major == 5 and minor < 16) or (major == 5 and minor == 16 and patch < 11)):
                    is_dirty_pipe_candidate = True
                self.vuln_indicators.append(
                    {
                        "cve": "CVE-2022-0847",
                        "name": "Dirty Pipe",
                        "vulnerable_version_match": is_dirty_pipe_candidate,
                        "kernel_parsed": f"{major}.{minor}.{patch}",
                    }
                )

            # 2. PwnKit (CVE-2021-4034): SUID pkexec
            if self.parameters.get("check_pwnkit_pkexec", True):
                pkexec_path = shutil.which("pkexec")
                is_suid = False
                if pkexec_path and os.path.exists(pkexec_path):
                    try:
                        st = os.stat(pkexec_path)
                        is_suid = bool(st.st_mode & stat.S_ISUID)
                    except Exception:
                        pass
                self.vuln_indicators.append(
                    {
                        "cve": "CVE-2021-4034",
                        "name": "PwnKit",
                        "pkexec_present": bool(pkexec_path),
                        "pkexec_suid": is_suid,
                    }
                )
        else:
            # Windows heuristic check
            self.vuln_indicators.append(
                {
                    "cve": "GENERIC_WIN_KERNEL",
                    "name": "Windows Build Check",
                    "build": self.kernel_version,
                    "vulnerable_version_match": False,
                }
            )

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        release_data = {
            "os_type": self.os_type,
            "kernel_release": self.kernel_release,
            "kernel_version": self.kernel_version,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="system_telemetry",
                identifier="kernel_release_info",
                sha256=hashlib.sha256(json.dumps(release_data).encode("utf-8")).hexdigest(),
                data=release_data,
            )
        )

        indicators_data = {
            "indicators_evaluated": len(self.vuln_indicators),
            "findings": self.vuln_indicators,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="vulnerability_audit",
                identifier="vulnerability_indicators",
                sha256=hashlib.sha256(json.dumps(indicators_data).encode("utf-8")).hexdigest(),
                data=indicators_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.kernel_release = ""
        self.kernel_version = ""
        self.os_type = ""
        self.vuln_indicators.clear()
        return True
