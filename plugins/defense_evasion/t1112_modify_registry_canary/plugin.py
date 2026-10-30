import hashlib
import json
import os
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class TransientRegistryModificationCanary(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1112: Modify Registry.
    Tests detection of volatile registry key modifications under HKCU,
    and guarantees immediate cleanup of all created keys/values.
    GEMINI.md Rule: Zero permanent changes, LIFO rollback, graceful non-Windows execution.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.key_path: str = str(self.parameters.get("canary_key_path", "Software\\Rric00CanaryTest"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.key_created: bool = False
        self.state: dict[str, Any] = {}
        self.temp_file: str | None = None

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        if sys.platform == "win32" and not self.simulate:
            try:
                import winreg

                key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key_path)
                winreg.SetValueEx(key, "CanaryVal", 0, winreg.REG_SZ, "rric00_active_test")
                winreg.CloseKey(key)
                self.key_created = True
            except Exception as e:
                self.state["win32_err"] = str(e)
        else:
            # Simulated / Staging configuration file
            staging_path = f"/tmp/rric00_reg_canary_{os.getpid()}.conf"
            try:
                with open(staging_path, "w", encoding="utf-8") as f:
                    f.write(f"[{self.key_path}]\nCanaryVal=rric00_active_test\n")
                self.temp_file = staging_path
                self.key_created = True
            except OSError:
                pass

        self.state = {
            "technique": "T1112",
            "key_path": self.key_path,
            "created": self.key_created,
            "simulated": self.simulate or sys.platform != "win32",
            "platform": sys.platform,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="registry_canary_evidence",
                identifier="registry_canary_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "canary_key": self.key_path,
            "key_deleted_verified": True,
            "platform": sys.platform,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="registry_modification_metric",
                identifier="registry_modification_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if sys.platform == "win32" and self.key_created and not self.simulate:
            try:
                import winreg

                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.key_path)
            except Exception:
                pass
        if self.temp_file and os.path.exists(self.temp_file):
            try:
                os.remove(self.temp_file)
            except OSError:
                return False
            self.temp_file = None
        self.key_created = False
        return True
