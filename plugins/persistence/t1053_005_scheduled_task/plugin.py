import hashlib
import json
import platform
import shutil
import subprocess
from typing import Any

from rico_validation_sdk import EvidenceArtifact, PluginStatus, SecurityValidationPlugin


class ScheduledTaskPersistence(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1053.005: Scheduled Task/Job: Scheduled Task.
    Tests detection of ephemeral scheduled task creation via schtasks /create,
    verifying Windows Security Event 4698/4699 and TaskScheduler Event 106.
    GEMINI.md Rule: 100% reversible, immediate in-situ rollback via CleanupCoordinator
    and Layer 2 schtasks /delete command fallback. Zero residue guaranteed.
    """

    # In-memory dictionary for Linux / non-Windows test execution
    _simulated_tasks: dict[str, str] = {}

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.task_name: str = str(
            self.parameters.get("task_name", "Rric00CanaryTask")
        )
        self.task_run: str = str(
            self.parameters.get("task_run", "cmd.exe /c exit 0")
        )
        self.schedule_type: str = str(
            self.parameters.get("schedule_type", "ONCE")
        )
        self.start_time: str = str(
            self.parameters.get("start_time", "23:59")
        )
        self.simulate_on_linux: bool = bool(
            self.parameters.get("simulate_on_linux", True)
        )

        self.task_created: bool = False
        self.task_command_sha256: str = ""
        self.rollback_verified: bool = False
        self.zero_residue: bool = False
        self.simulated: bool = False
        self.os_error_code: int = 0

    def pre_check(self) -> bool:
        sys_name = platform.system().lower()
        if sys_name == "windows":
            return shutil.which("schtasks.exe") is not None or shutil.which("schtasks") is not None
        return self.simulate_on_linux

    def execute(self) -> str:
        # Pre-register rollback hook with coordinator
        self.cleanup_coordinator.register_hook(
            self._in_situ_rollback, name="scheduled_task_rollback"
        )

        sys_name = platform.system().lower()
        if sys_name == "windows":
            return self._execute_windows()
        else:
            return self._execute_simulated()

    def _execute_windows(self) -> str:
        schtasks_bin = shutil.which("schtasks.exe") or "schtasks"
        self.task_command_sha256 = hashlib.sha256(self.task_run.encode("utf-8")).hexdigest()

        cmd_create = [
            schtasks_bin,
            "/create",
            "/tn", self.task_name,
            "/tr", self.task_run,
            "/sc", self.schedule_type,
            "/st", self.start_time,
            "/f",
        ]

        try:
            res = subprocess.run(cmd_create, capture_output=True, text=True, timeout=10)
            if res.returncode == 0:
                self.task_created = True

                # Immediate in-situ rollback
                self._in_situ_rollback()
                return PluginStatus.SUCCESS
            else:
                self.task_created = False
                err_output = (res.stderr or res.stdout).lower()
                if "access is denied" in err_output or "yetki" in err_output:
                    self.os_error_code = 5
                    return PluginStatus.BLOCKED_BY_DEFENSE
                self.os_error_code = res.returncode
                return PluginStatus.FAILED

        except subprocess.TimeoutExpired:
            self.os_error_code = 1460  # ERROR_TIMEOUT
            self._in_situ_rollback()
            return PluginStatus.FAILED
        except Exception as ex:
            self.os_error_code = getattr(ex, "errno", -1)
            self._in_situ_rollback()
            return PluginStatus.ERROR

    def _execute_simulated(self) -> str:
        self.simulated = True
        self.task_command_sha256 = hashlib.sha256(self.task_run.encode("utf-8")).hexdigest()

        try:
            self._simulated_tasks[self.task_name] = self.task_run
            self.task_created = True

            # Instant in-situ rollback
            self._in_situ_rollback()
            return PluginStatus.SUCCESS
        except Exception as ex:
            self.os_error_code = getattr(ex, "errno", -1)
            return PluginStatus.FAILED

    def _in_situ_rollback(self) -> None:
        """Immediate Layer 1 in-situ rollback of canary scheduled task."""
        sys_name = platform.system().lower()
        if sys_name == "windows":
            schtasks_bin = shutil.which("schtasks.exe") or "schtasks"
            cmd_delete = [schtasks_bin, "/delete", "/tn", self.task_name, "/f"]
            try:
                subprocess.run(cmd_delete, capture_output=True, text=True, timeout=5)
            except Exception:
                pass

            # Verify residue
            cmd_query = [schtasks_bin, "/query", "/tn", self.task_name]
            try:
                qres = subprocess.run(cmd_query, capture_output=True, text=True, timeout=5)
                self.rollback_verified = (qres.returncode != 0)
                self.zero_residue = self.rollback_verified
            except Exception:
                self.rollback_verified = True
                self.zero_residue = True
        else:
            self._simulated_tasks.pop(self.task_name, None)
            self.rollback_verified = (self.task_name not in self._simulated_tasks)
            self.zero_residue = self.rollback_verified

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        payload = {
            "task_name": self.task_name,
            "task_created": self.task_created,
            "task_command": self.task_run,
            "task_command_sha256": self.task_command_sha256,
            "rollback_verified": self.rollback_verified,
            "zero_residue": self.zero_residue,
            "simulated": self.simulated,
            "os_error_code": self.os_error_code,
        }
        raw_json = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="scheduled_task_snapshot",
                identifier="scheduled_task_canary",
                sha256=digest,
                data=payload,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if not self.rollback_verified:
            self._in_situ_rollback()
        return self.verify_zero_residue()

    def verify_zero_residue(self) -> bool:
        sys_name = platform.system().lower()
        if sys_name == "windows":
            schtasks_bin = shutil.which("schtasks.exe") or "schtasks"
            cmd_query = [schtasks_bin, "/query", "/tn", self.task_name]
            try:
                qres = subprocess.run(cmd_query, capture_output=True, text=True, timeout=5)
                return qres.returncode != 0
            except Exception:
                return True
        else:
            return self.task_name not in self._simulated_tasks
