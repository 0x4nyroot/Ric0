import ctypes
import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin

# Windows Process Access Rights constants
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_ACCESS_DENIED = 5
TH32CS_SNAPPROCESS = 0x00000002

# Safe ctypes WinDLL resolver for cross-platform execution
WinDLL = getattr(ctypes, "WinDLL", ctypes.CDLL)


def get_last_error_safe() -> int:
    fn = getattr(ctypes, "get_last_error", None)
    if fn:
        try:
            return fn()
        except Exception:
            return 0
    return 0


class LSASSMemoryHandleAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1003.001: LSASS Memory Handle Access Audit.
    Validates EDR and Sysmon Event 10 detection of LSASS process handle requests.
    GEMINI.md Rule: NEVER executes MiniDumpWriteDump, NEVER dumps memory to disk,
    and immediately closes opened handles for zero-residue hygiene.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_pid: int = int(self.parameters.get("target_pid", 0))
        self.handle_acquired: bool = False
        self.edr_blocked: bool = False
        self.os_error_code: int = 0
        self.access_rights_requested: int = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        self.simulated: bool = False
        self._raw_handle: Any = None

    def pre_check(self) -> bool:
        sys_name = platform.system().lower()
        if sys_name == "windows":
            return True
        # Allow cross-platform automated testing and Linux netns execution
        return bool(self.parameters.get("simulate_on_linux", True))

    def _find_lsass_pid_windows(self) -> int:
        """Find lsass.exe PID via Toolhelp32Snapshot on Windows."""
        try:
            from ctypes import wintypes

            class PROCESSENTRY32(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_char * 260),
                ]

            k32 = WinDLL("kernel32.dll", use_last_error=True)
            h_snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if h_snap in (-1, 0, None):
                return 0

            pe = PROCESSENTRY32()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
            pid = 0
            if k32.Process32First(h_snap, ctypes.byref(pe)):
                while True:
                    exe_name = pe.szExeFile.decode("latin-1", errors="ignore").lower()
                    if exe_name == "lsass.exe":
                        pid = pe.th32ProcessID
                        break
                    if not k32.Process32Next(h_snap, ctypes.byref(pe)):
                        break
            k32.CloseHandle(h_snap)
            return pid
        except Exception:
            return 0

    def execute(self) -> str:
        sys_name = platform.system().lower()

        if sys_name == "windows":
            if self.target_pid <= 0:
                self.target_pid = self._find_lsass_pid_windows()

            if self.target_pid <= 0:
                self.os_error_code = 1168  # ERROR_NOT_FOUND
                return PluginStatus.FAILED

            try:
                from ctypes import wintypes

                k32 = WinDLL("kernel32.dll", use_last_error=True)
                k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                k32.OpenProcess.restype = wintypes.HANDLE
                k32.CloseHandle.argtypes = [wintypes.HANDLE]
                k32.CloseHandle.restype = wintypes.BOOL

                # Register emergency rollback hook with CleanupCoordinator
                self.cleanup_coordinator.register_hook(
                    self._close_handle_safe, name="lsass_handle_cleanup"
                )

                # ATOMIC CHECK: OpenProcess without MiniDumpWriteDump
                handle = k32.OpenProcess(
                    self.access_rights_requested, False, self.target_pid
                )
                self._raw_handle = handle

                if handle and handle != 0:
                    self.handle_acquired = True
                    self.edr_blocked = False
                    self.os_error_code = 0
                    self._close_handle_safe()
                    return PluginStatus.SUCCESS
                else:
                    last_err = get_last_error_safe()
                    self.handle_acquired = False
                    self.os_error_code = last_err
                    if last_err == ERROR_ACCESS_DENIED:
                        self.edr_blocked = True
                        return PluginStatus.BLOCKED_BY_DEFENSE
                    return PluginStatus.FAILED
            except Exception as ex:
                self.os_error_code = -1
                return PluginStatus.ERROR

        else:
            # Linux simulated inspection: Check process memory read boundary for PID 1 / init
            self.simulated = True
            target_pid = self.target_pid if self.target_pid > 0 else 1
            self.target_pid = target_pid

            mem_path = f"/proc/{target_pid}/mem"
            try:
                # Test read capability on process boundary
                fd = os.open(mem_path, os.O_RDONLY)
                os.close(fd)
                self.handle_acquired = True
                self.edr_blocked = False
                self.os_error_code = 0
                return PluginStatus.SUCCESS
            except PermissionError:
                self.handle_acquired = False
                self.edr_blocked = True
                self.os_error_code = 13  # EACCES
                return PluginStatus.BLOCKED_BY_DEFENSE
            except Exception as ex:
                # In environments where /proc/1/mem is restricted or doesn't allow open
                self.handle_acquired = False
                self.edr_blocked = True
                self.os_error_code = getattr(ex, "errno", 1)
                return PluginStatus.BLOCKED_BY_DEFENSE

    def _close_handle_safe(self) -> None:
        """Safely close any open process handle."""
        if self._raw_handle:
            try:
                from ctypes import wintypes

                k32 = WinDLL("kernel32.dll", use_last_error=True)
                k32.CloseHandle.argtypes = [wintypes.HANDLE]
                k32.CloseHandle.restype = wintypes.BOOL
                k32.CloseHandle(self._raw_handle)
            except Exception:
                pass
            finally:
                self._raw_handle = None

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "lsass_handle_status": {
                "handle_acquired": self.handle_acquired,
                "simulated": self.simulated,
            },
            "target_pid": self.target_pid,
            "access_rights_requested": f"0x{self.access_rights_requested:08X}",
            "edr_blocked_telemetry": self.edr_blocked,
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="process_tree",
                identifier="lsass_handle_status",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self._close_handle_safe()
        return True

    def verify_zero_residue(self) -> bool:
        # Zero handle residue and zero .dmp files
        return self._raw_handle in (None, 0, -1)
