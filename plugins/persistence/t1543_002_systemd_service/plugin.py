import hashlib
import json
import os
import platform
import shutil
import subprocess
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

CANARY_UNIT_CONTENT = """[Unit]
Description=Rric00 Ephemeral Security Validation Canary (T1543.002)
Documentation=https://github.com/mehmetokur756/Rric00

[Service]
Type=oneshot
ExecStart=/bin/true
RemainAfterExit=no
"""


class SystemdServicePersistence(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1543.002: Create or Modify System Process - Systemd Ephemeral Service.
    Tests detection of volatile systemd unit registration in /run/systemd/system.
    GEMINI.md Rule: 100% reversible, immediate in-situ rollback via CleanupCoordinator
    and Layer 2 cleanup_commands. Guaranteed zero system residue.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.unit_name: str = str(
            self.parameters.get("unit_name", "rric00-canary.service")
        )
        self.unit_dir: str = str(
            self.parameters.get("unit_dir", "/run/systemd/system")
        )
        self.exec_daemon_reload: bool = bool(
            self.parameters.get("exec_daemon_reload", True)
        )
        self.unit_path: str = os.path.join(self.unit_dir, self.unit_name)
        self.unit_created: bool = False
        self.unit_sha256: str = ""
        self.daemon_reload_invoked: bool = False
        self.cleanup_verified: bool = False
        self.os_error_code: int = 0

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # Pre-register rollback hook with coordinator to guarantee cleanup even on exception
        self.cleanup_coordinator.register_hook(
            self._in_situ_rollback, name="systemd_unit_rollback"
        )

        try:
            # Ensure target runtime directory exists if permissions permit
            if not os.path.exists(self.unit_dir):
                os.makedirs(self.unit_dir, exist_ok=True)

            # Write unit file
            with open(self.unit_path, "w", encoding="utf-8") as f:
                f.write(CANARY_UNIT_CONTENT)

            self.unit_created = True
            self.unit_sha256 = hashlib.sha256(
                CANARY_UNIT_CONTENT.encode("utf-8")
            ).hexdigest()

            # Execute daemon-reload if requested and systemctl binary exists
            if self.exec_daemon_reload and shutil.which("systemctl"):
                try:
                    res = subprocess.run(
                        ["systemctl", "daemon-reload"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if res.returncode == 0:
                        self.daemon_reload_invoked = True
                except Exception:
                    self.daemon_reload_invoked = False

            # Immediate in-situ rollback (test canary creation & instant cleanup)
            self._in_situ_rollback()
            return PluginStatus.SUCCESS

        except PermissionError:
            self.unit_created = False
            self.os_error_code = 13  # EACCES
            # Linux DAC blocked unprivileged unit creation
            return PluginStatus.BLOCKED_BY_DEFENSE

        except Exception as ex:
            self.unit_created = False
            self.os_error_code = getattr(ex, "errno", -1)
            return PluginStatus.FAILED

    def _in_situ_rollback(self) -> None:
        """Immediate Layer 1 in-situ rollback of unit file and daemon-reload."""
        if os.path.exists(self.unit_path):
            try:
                os.unlink(self.unit_path)
            except Exception:
                pass

        if self.daemon_reload_invoked and shutil.which("systemctl"):
            try:
                subprocess.run(
                    ["systemctl", "daemon-reload"],
                    capture_output=True,
                    timeout=5,
                )
            except Exception:
                pass

        self.cleanup_verified = not os.path.exists(self.unit_path)

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "unit_creation_status": {
                "unit_created": self.unit_created,
                "unit_name": self.unit_name,
            },
            "unit_path": self.unit_path,
            "unit_sha256": self.unit_sha256,
            "daemon_reload_invoked": self.daemon_reload_invoked,
            "cleanup_verified": not os.path.exists(self.unit_path),
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="file_digest",
                identifier="systemd_unit_status",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._in_situ_rollback()
        return not os.path.exists(self.unit_path)

    def verify_zero_residue(self) -> bool:
        return not os.path.exists(self.unit_path)
