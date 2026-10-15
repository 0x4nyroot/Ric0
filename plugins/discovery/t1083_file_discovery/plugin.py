import hashlib
import json
import os
import platform
import stat
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class FileDirectoryDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1083: File and Directory Discovery.
    Validates host file auditing by enumerating sensitive system configuration paths
    and auditing SUID / SGID execution bit permissions.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.sensitive_results = {}
        self.suid_binaries = []

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Audit sensitive paths
        paths_to_check = ["/etc/shadow", "/etc/sudoers", "/etc/passwd", "/var/log/auth.log"]
        results = {}

        for p in paths_to_check:
            exists = os.path.exists(p)
            readable = False
            if exists:
                try:
                    with open(p, "rb") as f:
                        f.read(1)
                    readable = True
                except PermissionError:
                    readable = False
                except Exception:
                    readable = False
            results[p] = {"exists": exists, "readable": readable}

        self.sensitive_results = results

        # 2. Enumerate common SUID binaries if requested
        if self.parameters.get("scan_suid_binaries", True):
            suid_found = []
            target_dirs = ["/usr/bin", "/bin"]
            for d in target_dirs:
                if os.path.isdir(d):
                    try:
                        for fname in os.listdir(d):
                            fpath = os.path.join(d, fname)
                            try:
                                st = os.lstat(fpath)
                                if stat.S_ISREG(st.st_mode) and (st.st_mode & stat.S_ISUID):
                                    suid_found.append(fpath)
                                    if len(suid_found) >= 20:
                                        break
                            except Exception:
                                continue
                    except Exception:
                        pass
                if len(suid_found) >= 20:
                    break
            self.suid_binaries = sorted(suid_found)

        return "SUCCESS"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        # Sensitive paths status artifact
        sens_json = json.dumps(self.sensitive_results, sort_keys=True)
        sens_digest = hashlib.sha256(sens_json.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="sensitive_paths_status",
                sha256=sens_digest,
                data=dict(self.sensitive_results),
            )
        )

        # SUID binaries summary artifact
        suid_str = ",".join(self.suid_binaries)
        suid_digest = hashlib.sha256(suid_str.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="suid_binaries_summary",
                sha256=suid_digest,
                data={"suid_binaries": list(self.suid_binaries), "count": len(self.suid_binaries)},
            )
        )

        return evidence

    def cleanup(self) -> bool:
        # In-situ zero-residue cleanup: wipe memory collections
        self.sensitive_results.clear()
        self.suid_binaries.clear()
        return True
