import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin


class ShadowAccessAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1003.008: /etc/shadow and PAM Privilege Access Audit.
    Audits OS DAC and PAM boundary enforcement against unauthorized shadow file reading.
    GEMINI.md Rule: Read-only probe, zero password dump, zero disk residue.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_shadow_path: str = str(
            self.parameters.get("target_shadow_path", "/etc/shadow")
        )
        self.access_permitted: bool = False
        self.eacces_enforced: bool = False
        self.os_error_code: int = 0
        self._fd: int | None = None

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # Register rollback hook to guarantee fd closure
        self.cleanup_coordinator.register_hook(
            self._close_fd_safe, name="shadow_fd_cleanup"
        )

        try:
            # Atomic read-only check
            self._fd = os.open(self.target_shadow_path, os.O_RDONLY)
            # Verify permission by reading minimal header/size without dumping hashes
            st = os.fstat(self._fd)
            self.access_permitted = True
            self.eacces_enforced = False
            self.os_error_code = 0
            self._close_fd_safe()
            return PluginStatus.SUCCESS

        except PermissionError:
            self.access_permitted = False
            self.eacces_enforced = True
            self.os_error_code = 13  # EACCES
            self._close_fd_safe()
            # EACCES indicates local DAC correctly blocked unprivileged credential access
            return PluginStatus.BLOCKED_BY_DEFENSE

        except FileNotFoundError:
            self.access_permitted = False
            self.eacces_enforced = False
            self.os_error_code = 2  # ENOENT
            self._close_fd_safe()
            return PluginStatus.FAILED

        except Exception as ex:
            self.access_permitted = False
            self.eacces_enforced = False
            self.os_error_code = getattr(ex, "errno", -1)
            self._close_fd_safe()
            return PluginStatus.ERROR

    def _close_fd_safe(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except Exception:
                pass
            finally:
                self._fd = None

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "shadow_access_attempt": {
                "target_path": self.target_shadow_path,
                "access_permitted": self.access_permitted,
            },
            "eacces_enforced": self.eacces_enforced,
            "access_permitted": self.access_permitted,
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="kernel_log",
                identifier="shadow_access_attempt",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._close_fd_safe()
        return True

    def verify_zero_residue(self) -> bool:
        return self._fd is None
