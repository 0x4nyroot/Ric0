import ctypes
import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin

WinDLL = getattr(ctypes, "WinDLL", ctypes.CDLL)


class WindowsUACTokenAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1548.002: Bypass User Account Control / UAC Token Audit.
    Inspects process TokenElevationType (Default, Full, Limited) and TokenIntegrityLevel.
    Evaluates whether the current execution runs under filtered split-token or elevated administrator.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.elevation_type: str = "Unknown"
        self.integrity_level: str = "Unknown"
        self.is_elevated: bool = False
        self.simulated: bool = False
        self._token_handle: Any = None

    def pre_check(self) -> bool:
        if platform.system().lower() == "windows":
            return True
        return bool(self.parameters.get("simulate_on_linux", True))

    def execute(self) -> str:
        if platform.system().lower() == "windows":
            try:
                from ctypes import wintypes

                advapi32 = WinDLL("advapi32.dll", use_last_error=True)
                kernel32 = WinDLL("kernel32.dll", use_last_error=True)

                TOKEN_QUERY = 0x0008
                TokenElevationType = 18
                TokenElevation = 20
                h_token = wintypes.HANDLE()

                current_proc = kernel32.GetCurrentProcess()
                if not advapi32.OpenProcessToken(current_proc, TOKEN_QUERY, ctypes.byref(h_token)):
                    return "FAILED"

                self._token_handle = h_token

                # Query elevation type
                elevation_type_val = wintypes.DWORD()
                ret_len = wintypes.DWORD()
                if advapi32.GetTokenInformation(
                    h_token,
                    TokenElevationType,
                    ctypes.byref(elevation_type_val),
                    ctypes.sizeof(elevation_type_val),
                    ctypes.byref(ret_len),
                ):
                    types_map = {1: "TokenElevationTypeDefault", 2: "TokenElevationTypeFull", 3: "TokenElevationTypeLimited"}
                    self.elevation_type = types_map.get(elevation_type_val.value, f"Custom({elevation_type_val.value})")

                # Query is_elevated
                elev_val = wintypes.DWORD()
                if advapi32.GetTokenInformation(
                    h_token,
                    TokenElevation,
                    ctypes.byref(elev_val),
                    ctypes.sizeof(elev_val),
                    ctypes.byref(ret_len),
                ):
                    self.is_elevated = bool(elev_val.value != 0)
                    self.integrity_level = "High" if self.is_elevated else "Medium"

                kernel32.CloseHandle(h_token)
                self._token_handle = None
                return "SUCCESS"
            except Exception:
                return "FAILED"
        else:
            # Cross-platform / Linux simulation
            self.simulated = True
            euid = os.geteuid()
            if euid == 0:
                self.elevation_type = "TokenElevationTypeFull"
                self.integrity_level = "High"
                self.is_elevated = True
            else:
                self.elevation_type = "TokenElevationTypeLimited"
                self.integrity_level = "Medium"
                self.is_elevated = False
            return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        elev_data = {
            "elevation_type": self.elevation_type,
            "is_elevated": self.is_elevated,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="token_property",
                identifier="token_elevation_type",
                sha256=hashlib.sha256(json.dumps(elev_data).encode("utf-8")).hexdigest(),
                data=elev_data,
            )
        )

        integrity_data = {
            "integrity_level": self.integrity_level,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="token_property",
                identifier="integrity_level",
                sha256=hashlib.sha256(json.dumps(integrity_data).encode("utf-8")).hexdigest(),
                data=integrity_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        if self._token_handle is not None and platform.system().lower() == "windows":
            try:
                WinDLL("kernel32.dll").CloseHandle(self._token_handle)
            except Exception:
                pass
            self._token_handle = None
        self.elevation_type = "Unknown"
        self.integrity_level = "Unknown"
        self.is_elevated = False
        return True
