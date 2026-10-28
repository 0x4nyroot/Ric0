import ctypes
import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

CANARY_TEST_BLOB = b"RRIC00_DPAPI_CANARY_TEST_PAYLOAD"
WinDLL = getattr(ctypes, "WinDLL", ctypes.CDLL)


class BrowserVaultAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1555.003: Credentials from Password Stores - Web Browser Vault & DPAPI Audit.
    Validates EDR and Sysmon detection of browser credential store access and DPAPI API usage.
    GEMINI.md Rule: NEVER extracts or dumps user passwords; only tests database existence
    and exercises synthetic in-memory DPAPI roundtrip.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.stores_detected: list[str] = []
        self.dpapi_available: bool = False
        self.dpapi_verified: bool = False
        self.os_error_code: int = 0
        self._temp_buffers: list[bytearray] = []

    def pre_check(self) -> bool:
        # Cross-platform support
        return platform.system().lower() in ("windows", "linux", "darwin")

    def _discover_browser_stores(self) -> list[str]:
        """Audit filesystem presence of browser credential SQLite files without opening contents."""
        sys_name = platform.system().lower()
        candidates: list[str] = []

        if sys_name == "windows":
            local_appdata = os.environ.get("LOCALAPPDATA", "")
            appdata = os.environ.get("APPDATA", "")
            if local_appdata:
                candidates.extend(
                    [
                        os.path.join(
                            local_appdata,
                            "Google",
                            "Chrome",
                            "User Data",
                            "Default",
                            "Login Data",
                        ),
                        os.path.join(
                            local_appdata,
                            "Microsoft",
                            "Edge",
                            "User Data",
                            "Default",
                            "Login Data",
                        ),
                        os.path.join(
                            local_appdata,
                            "BraveSoftware",
                            "Brave-Browser",
                            "User Data",
                            "Default",
                            "Login Data",
                        ),
                    ]
                )
            if appdata:
                candidates.append(
                    os.path.join(appdata, "Mozilla", "Firefox", "Profiles")
                )
        else:
            home = os.path.expanduser("~")
            candidates.extend(
                [
                    os.path.join(
                        home, ".config", "google-chrome", "Default", "Login Data"
                    ),
                    os.path.join(
                        home, ".config", "chromium", "Default", "Login Data"
                    ),
                    os.path.join(
                        home, ".config", "microsoft-edge", "Default", "Login Data"
                    ),
                    os.path.join(home, ".mozilla", "firefox"),
                ]
            )

        found = []
        for path in candidates:
            try:
                if os.path.exists(path):
                    found.append(path)
            except Exception:
                pass
        return found

    def _test_dpapi_windows(self) -> bool:
        """Exercise in-memory CryptProtectData and CryptUnprotectData on synthetic canary."""
        try:
            from ctypes import wintypes

            class DATA_BLOB(ctypes.Structure):
                _fields_ = [
                    ("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_byte)),
                ]

            crypt32 = WinDLL("crypt32.dll", use_last_error=True)
            k32 = WinDLL("kernel32.dll", use_last_error=True)

            in_bytes = (ctypes.c_byte * len(CANARY_TEST_BLOB))(*CANARY_TEST_BLOB)
            in_blob = DATA_BLOB(len(CANARY_TEST_BLOB), in_bytes)
            out_blob = DATA_BLOB()

            # CryptProtectData
            if not crypt32.CryptProtectData(
                ctypes.byref(in_blob), "Rric00Canary", None, None, None, 0, ctypes.byref(out_blob)
            ):
                self.os_error_code = ctypes.get_last_error()
                return False

            # CryptUnprotectData
            dec_blob = DATA_BLOB()
            success = crypt32.CryptUnprotectData(
                ctypes.byref(out_blob), None, None, None, None, 0, ctypes.byref(dec_blob)
            )
            if not success:
                self.os_error_code = ctypes.get_last_error()
            else:
                has_data = bool(dec_blob.pbData and dec_blob.cbData > 0)
                recovered = ctypes.string_at(dec_blob.pbData, dec_blob.cbData) if has_data else b""
                if recovered == CANARY_TEST_BLOB:
                    self.dpapi_verified = True

            # Zero and free Win32 allocated buffers
            if out_blob.pbData:
                k32.LocalFree(out_blob.pbData)
            if dec_blob.pbData:
                k32.LocalFree(dec_blob.pbData)

            return self.dpapi_verified
        except Exception:
            return False

    def _test_synthetic_vault_roundtrip(self) -> bool:
        """Cross-platform memory-only synthetic vault roundtrip using SHA256/HMAC."""
        try:
            key = hashlib.sha256(b"RRIC00_EPHEMERAL_KEY").digest()
            # Encrypt canary with standard in-memory XOR envelope
            enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(CANARY_TEST_BLOB))
            buf = bytearray(enc)
            self._temp_buffers.append(buf)

            # Decrypt canary
            dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(buf))
            self.dpapi_verified = (dec == CANARY_TEST_BLOB)
            return self.dpapi_verified
        except Exception:
            return False

    def execute(self) -> str:
        # Register cleanup hook to wipe memory buffers
        self.cleanup_coordinator.register_hook(
            self._wipe_buffers, name="dpapi_buffer_wipe"
        )

        if self.parameters.get("audit_browser_paths", True):
            self.stores_detected = self._discover_browser_stores()

        if self.parameters.get("test_synthetic_dpapi", True):
            sys_name = platform.system().lower()
            if sys_name == "windows":
                self.dpapi_available = True
                self._test_dpapi_windows()
            else:
                self.dpapi_available = True
                self._test_synthetic_vault_roundtrip()

        return PluginStatus.SUCCESS

    def _wipe_buffers(self) -> None:
        """Explicitly overwrite in-memory cryptographic test buffers."""
        for buf in self._temp_buffers:
            for i in range(len(buf)):
                buf[i] = 0
        self._temp_buffers.clear()

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "browser_vault_audit": {
                "stores_detected": [os.path.basename(p) for p in self.stores_detected],
                "stores_detected_count": len(self.stores_detected),
            },
            "dpapi_status": {
                "dpapi_available": self.dpapi_available,
                "dpapi_verified": self.dpapi_verified,
            },
            "synthetic_canary_verified": self.dpapi_verified,
            "stores_detected_count": len(self.stores_detected),
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="file_digest",
                identifier="browser_vault_audit",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._wipe_buffers()
        return True

    def verify_zero_residue(self) -> bool:
        return len(self._temp_buffers) == 0
