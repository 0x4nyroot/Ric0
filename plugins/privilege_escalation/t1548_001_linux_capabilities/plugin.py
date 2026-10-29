import hashlib
import json
import os
import platform
import subprocess
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class LinuxCapabilitiesAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1548.001: Setuid and Setgid / Linux Capabilities.
    Audits process effective capabilities (CapEff, CapPrm, CapInh, CapBnd) via /proc/self/status.
    Scans system binaries using getcap to identify elevated file capabilities (e.g. cap_setuid, cap_dac_override).
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.cap_eff_raw: str = ""
        self.cap_map: dict[str, str] = {}
        self.bin_capabilities: list[dict[str, str]] = []

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Parse /proc/self/status capabilities
        if self.parameters.get("inspect_current_capeff", True) and os.path.exists("/proc/self/status"):
            try:
                with open("/proc/self/status", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if line.startswith("Cap"):
                            parts = line.strip().split(":")
                            if len(parts) == 2:
                                self.cap_map[parts[0].strip()] = parts[1].strip()
                self.cap_eff_raw = self.cap_map.get("CapEff", "0000000000000000")
            except Exception:
                self.cap_eff_raw = "READ_ERROR"

        # 2. Bounded scan of common system binaries with getcap
        if self.parameters.get("scan_system_binaries", True):
            scan_dirs = ["/usr/bin", "/usr/sbin", "/bin"]
            for sdir in scan_dirs:
                if not os.path.isdir(sdir):
                    continue
                try:
                    res = subprocess.run(
                        ["getcap", "-r", sdir],
                        capture_output=True,
                        text=True,
                        timeout=3,
                    )
                    if res.returncode == 0 and res.stdout:
                        for line in res.stdout.strip().splitlines()[:20]:
                            parts = line.strip().split()
                            if len(parts) >= 2:
                                self.bin_capabilities.append({"path": parts[0], "capabilities": " ".join(parts[1:])})
                except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
                    continue
                except Exception:
                    continue

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        eff_json = json.dumps(self.cap_map)
        evidence.append(
            EvidenceArtifact(
                artifact_type="proc_status",
                identifier="current_process_capeff",
                sha256=hashlib.sha256(eff_json.encode("utf-8")).hexdigest(),
                data={
                    "cap_eff": self.cap_eff_raw,
                    "all_caps": self.cap_map,
                },
            )
        )

        caps_json = json.dumps(self.bin_capabilities)
        evidence.append(
            EvidenceArtifact(
                artifact_type="file_capabilities",
                identifier="capabilities_found",
                sha256=hashlib.sha256(caps_json.encode("utf-8")).hexdigest(),
                data={
                    "count": len(self.bin_capabilities),
                    "items": self.bin_capabilities,
                },
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.cap_eff_raw = ""
        self.cap_map.clear()
        self.bin_capabilities.clear()
        return True
