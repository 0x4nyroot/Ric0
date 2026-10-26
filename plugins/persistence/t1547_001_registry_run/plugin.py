import hashlib
import json
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

try:
    import winreg
except ImportError:
    winreg = None


class RegistryRunPersistence(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1547.001: Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder.
    Validates EDR and Sysmon Event 13 (RegistryValueSet) detection by writing an ephemeral
    canary value into the HKCU Run registry key and instantly rolling it back.
    GEMINI.md Rule: 100% reversible, immediate in-situ rollback via CleanupCoordinator
    and Layer 2 reg delete command fallback. Zero residue guaranteed.
    """

    # In-memory dictionary for Linux/cross-platform simulation mode
    _simulated_registry: dict[str, str] = {}

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.root_key_name: str = str(
            self.parameters.get("root_key", "HKEY_CURRENT_USER")
        )
        self.sub_key: str = str(
            self.parameters.get(
                "sub_key", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            )
        )
        self.value_name: str = str(
            self.parameters.get("value_name", "Rric00Canary")
        )
        self.value_data: str = str(
            self.parameters.get(
                "value_data", "C:\\Windows\\System32\\cmd.exe /c exit 0"
            )
        )
        self.simulate_on_linux: bool = bool(
            self.parameters.get("simulate_on_linux", True)
        )

        self.value_written: bool = False
        self.value_data_sha256: str = ""
        self.rollback_verified: bool = False
        self.zero_residue: bool = False
        self.simulated: bool = False
        self.os_error_code: int = 0

    def pre_check(self) -> bool:
        sys_name = platform.system().lower()
        if sys_name == "windows":
            return True
        return self.simulate_on_linux

    def execute(self) -> str:
        # Register rollback hook with coordinator
        self.cleanup_coordinator.register_hook(
            self._in_situ_rollback, name="registry_run_rollback"
        )

        sys_name = platform.system().lower()
        if sys_name == "windows" and winreg is not None:
            return self._execute_windows()
        else:
            return self._execute_simulated()

    def _execute_windows(self) -> str:
        hkey_root = (
            winreg.HKEY_LOCAL_MACHINE
            if "LOCAL_MACHINE" in self.root_key_name
            else winreg.HKEY_CURRENT_USER
        )

        try:
            # Open or create registry subkey
            with winreg.CreateKeyEx(
                hkey_root,
                self.sub_key,
                0,
                winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE,
            ) as key:
                # Write canary value
                winreg.SetValueEx(
                    key, self.value_name, 0, winreg.REG_SZ, self.value_data
                )
                self.value_written = True
                self.value_data_sha256 = hashlib.sha256(
                    self.value_data.encode("utf-8")
                ).hexdigest()

                # Verify written value
                val, _ = winreg.QueryValueEx(key, self.value_name)
                if val != self.value_data:
                    self.os_error_code = 1359  # ERROR_INTERNAL_ERROR
                    return PluginStatus.FAILED

            # Instant in-situ rollback
            self._in_situ_rollback()
            return PluginStatus.SUCCESS

        except PermissionError:
            self.value_written = False
            self.os_error_code = 5  # ERROR_ACCESS_DENIED
            return PluginStatus.BLOCKED_BY_DEFENSE
        except Exception as ex:
            self.value_written = False
            self.os_error_code = getattr(ex, "winerror", -1)
            return PluginStatus.FAILED

    def _execute_simulated(self) -> str:
        self.simulated = True
        key_full = f"{self.root_key_name}\\{self.sub_key}\\{self.value_name}"

        try:
            # Simulate write
            self._simulated_registry[key_full] = self.value_data
            self.value_written = True
            self.value_data_sha256 = hashlib.sha256(
                self.value_data.encode("utf-8")
            ).hexdigest()

            # Verify in simulated store
            if self._simulated_registry.get(key_full) != self.value_data:
                return PluginStatus.FAILED

            # Instant in-situ rollback
            self._in_situ_rollback()
            return PluginStatus.SUCCESS

        except Exception as ex:
            self.os_error_code = getattr(ex, "errno", -1)
            return PluginStatus.FAILED

    def _in_situ_rollback(self) -> None:
        """Immediate Layer 1 in-situ rollback of canary registry value."""
        sys_name = platform.system().lower()
        if sys_name == "windows" and winreg is not None:
            hkey_root = (
                winreg.HKEY_LOCAL_MACHINE
                if "LOCAL_MACHINE" in self.root_key_name
                else winreg.HKEY_CURRENT_USER
            )
            try:
                with winreg.OpenKey(
                    hkey_root, self.sub_key, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE
                ) as key:
                    winreg.DeleteValue(key, self.value_name)
            except (FileNotFoundError, OSError):
                pass

            # Verify zero residue
            try:
                with winreg.OpenKey(hkey_root, self.sub_key, 0, winreg.KEY_QUERY_VALUE) as key:
                    winreg.QueryValueEx(key, self.value_name)
                    self.rollback_verified = False
                    self.zero_residue = False
            except (FileNotFoundError, OSError):
                self.rollback_verified = True
                self.zero_residue = True
        else:
            key_full = f"{self.root_key_name}\\{self.sub_key}\\{self.value_name}"
            self._simulated_registry.pop(key_full, None)
            self.rollback_verified = key_full not in self._simulated_registry
            self.zero_residue = self.rollback_verified

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "key_path": f"{self.root_key_name}\\{self.sub_key}",
            "value_name": self.value_name,
            "value_written": self.value_written,
            "value_data_sha256": self.value_data_sha256,
            "rollback_verified": self.rollback_verified,
            "zero_residue": self.zero_residue,
            "simulated": self.simulated,
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="registry_snapshot",
                identifier="registry_run_canary",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._in_situ_rollback()
        return self.verify_zero_residue()

    def verify_zero_residue(self) -> bool:
        sys_name = platform.system().lower()
        if sys_name == "windows" and winreg is not None:
            hkey_root = (
                winreg.HKEY_LOCAL_MACHINE
                if "LOCAL_MACHINE" in self.root_key_name
                else winreg.HKEY_CURRENT_USER
            )
            try:
                with winreg.OpenKey(hkey_root, self.sub_key, 0, winreg.KEY_QUERY_VALUE) as key:
                    winreg.QueryValueEx(key, self.value_name)
                    return False
            except (FileNotFoundError, OSError):
                return True
        else:
            key_full = f"{self.root_key_name}\\{self.sub_key}\\{self.value_name}"
            return key_full not in self._simulated_registry
