import ctypes
import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin

WinDLL = getattr(ctypes, "WinDLL", ctypes.CDLL)


class ProcessInjectionHandleAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1055: Process Injection Memory Handle Access Audit.
    Evaluates whether the security boundary permits acquiring PROCESS_VM_WRITE / PROCESS_VM_OPERATION
    handles or PTRACE_ATTACH permissions against external processes.
    GEMINI.md Rule: NEVER injects shellcode, executes 0 bytes of memory write,
    and closes all OS process descriptors immediately.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.target_pid: int = int(self.parameters.get("target_pid", 0))
        self.handle_acquired: bool = False
        self.access_denied: bool = False
        self.rights_granted: list[str] = []
        self.os_error: str = ""
        self._raw_handle: Any = None

    def pre_check(self) -> bool:
        return platform.system().lower() in ("linux", "windows")

    def execute(self) -> str:
        sys_name = platform.system().lower()

        if self.target_pid <= 0:
            self.target_pid = os.getppid() if os.getppid() > 0 else os.getpid()

        if sys_name == "windows":
            try:
                from ctypes import wintypes

                k32 = WinDLL("kernel32.dll", use_last_error=True)
                PROCESS_VM_OPERATION = 0x0008
                PROCESS_VM_WRITE = 0x0020
                PROCESS_QUERY_INFORMATION = 0x0400

                desired_access = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION
                h_proc = k32.OpenProcess(desired_access, False, wintypes.DWORD(self.target_pid))

                if h_proc in (0, None, -1):
                    err = ctypes.get_last_error()
                    self.access_denied = True
                    self.os_error = f"OpenProcess failed with error {err}"
                else:
                    self.handle_acquired = True
                    self._raw_handle = h_proc
                    self.rights_granted = ["PROCESS_VM_OPERATION", "PROCESS_VM_WRITE", "PROCESS_QUERY_INFORMATION"]
                    k32.CloseHandle(h_proc)
                    self._raw_handle = None
                return "SUCCESS"
            except Exception as e:
                self.os_error = str(e)
                return "SUCCESS"
        else:
            # Linux: Check /proc/<pid>/mem write capability or yama ptrace_scope
            mem_path = f"/proc/{self.target_pid}/mem"
            try:
                if os.path.exists(mem_path):
                    # Attempt safe open in read-only to check existence, then check writable permissions
                    can_write = os.access(mem_path, os.W_OK)
                    if can_write:
                        self.handle_acquired = True
                        self.rights_granted = ["PROCFS_MEM_WRITE"]
                    else:
                        self.access_denied = True
                        self.os_error = "EACCES: /proc/<pid>/mem not writable without elevated ptrace"
                else:
                    self.os_error = f"PID {self.target_pid} mem path not accessible"
                return "SUCCESS"
            except Exception as e:
                self.os_error = str(e)
                return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        status_data = {
            "target_pid": self.target_pid,
            "handle_acquired": self.handle_acquired,
            "access_denied": self.access_denied,
            "os_error": self.os_error,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="process_security",
                identifier="handle_access_status",
                sha256=hashlib.sha256(json.dumps(status_data).encode("utf-8")).hexdigest(),
                data=status_data,
            )
        )

        rights_data = {
            "rights_granted": self.rights_granted,
            "zero_bytes_injected": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="access_rights",
                identifier="rights_granted",
                sha256=hashlib.sha256(json.dumps(rights_data).encode("utf-8")).hexdigest(),
                data=rights_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        if self._raw_handle is not None and platform.system().lower() == "windows":
            try:
                WinDLL("kernel32.dll").CloseHandle(self._raw_handle)
            except Exception:
                pass
            self._raw_handle = None
        self.handle_acquired = False
        self.access_denied = False
        self.rights_granted.clear()
        self.os_error = ""
        return True
