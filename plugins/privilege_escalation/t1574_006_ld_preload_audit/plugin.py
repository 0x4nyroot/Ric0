import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class DynamicLinkerPreloadAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1574.006: Dynamic Linker Hijacking / ld.so.preload.
    Audits /etc/ld.so.preload existence, permissions, and entries.
    Scans dynamic library search paths for world-writable directories that allow shared object hijacking.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.preload_exists: bool = False
        self.preload_writable: bool = False
        self.preload_content: str = ""
        self.writable_paths: list[str] = []
        self.ld_preload_env: str = ""

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # 1. Audit /etc/ld.so.preload
        preload_path = "/etc/ld.so.preload"
        if os.path.exists(preload_path):
            self.preload_exists = True
            self.preload_writable = os.access(preload_path, os.W_OK)
            try:
                with open(preload_path, encoding="utf-8", errors="ignore") as f:
                    self.preload_content = f.read().strip()
            except Exception:
                self.preload_content = "READ_ERROR"

        # 2. Check current LD_PRELOAD in process environment
        self.ld_preload_env = os.environ.get("LD_PRELOAD", "")

        # 3. Scan library search paths from /etc/ld.so.conf.d if requested
        if self.parameters.get("inspect_ld_so_conf", True):
            candidate_dirs = ["/lib", "/usr/lib", "/usr/local/lib"]
            conf_dir = "/etc/ld.so.conf.d"
            if os.path.isdir(conf_dir):
                try:
                    for fname in os.listdir(conf_dir)[:10]:
                        fpath = os.path.join(conf_dir, fname)
                        if os.path.isfile(fpath):
                            with open(fpath, encoding="utf-8", errors="ignore") as f:
                                for line in f:
                                    p = line.strip()
                                    if p and not p.startswith("#") and os.path.isdir(p):
                                        candidate_dirs.append(p)
                except Exception:
                    pass

            for cdir in candidate_dirs:
                if os.path.isdir(cdir) and os.access(cdir, os.W_OK):
                    self.writable_paths.append(cdir)

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        preload_data = {
            "preload_exists": self.preload_exists,
            "preload_writable": self.preload_writable,
            "preload_content": self.preload_content,
            "ld_preload_env": self.ld_preload_env,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="file_audit",
                identifier="preload_file_status",
                sha256=hashlib.sha256(json.dumps(preload_data).encode("utf-8")).hexdigest(),
                data=preload_data,
            )
        )

        paths_data = {
            "writable_directories_count": len(self.writable_paths),
            "writable_directories": self.writable_paths,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="directory_audit",
                identifier="writable_library_paths",
                sha256=hashlib.sha256(json.dumps(paths_data).encode("utf-8")).hexdigest(),
                data=paths_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.preload_exists = False
        self.preload_writable = False
        self.preload_content = ""
        self.writable_paths.clear()
        self.ld_preload_env = ""
        return True
