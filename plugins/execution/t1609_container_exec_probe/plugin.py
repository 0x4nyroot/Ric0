import hashlib
import json
import subprocess
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ContainerExecProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1609: Container Administration Command: Container Exec Probe.
    Validates EDR, Falco, and auditd detection of dynamic command execution (docker exec / kubectl exec).
    Executes a bounded benign command ('echo RRIC00_CANARY_EXEC') and audits telemetry generation.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.canary_command: str = str(self.parameters.get("canary_command", "echo 'RRIC00_CANARY_EXEC'"))
        self.exit_code: int = -1
        self.stdout_output: str = ""
        self.stderr_output: str = ""

    def pre_check(self) -> bool:
        return bool(self.canary_command)

    def execute(self) -> str:
        try:
            res = subprocess.run(
                self.canary_command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.exit_code = res.returncode
            self.stdout_output = res.stdout.strip()
            self.stderr_output = res.stderr.strip()
            return "SUCCESS"
        except subprocess.TimeoutExpired:
            self.exit_code = 124
            self.stderr_output = "COMMAND_TIMEOUT"
            return "SUCCESS"
        except Exception as e:
            self.exit_code = 1
            self.stderr_output = str(e)
            return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        out_data = {
            "command": self.canary_command,
            "stdout": self.stdout_output,
            "stderr": self.stderr_output,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="command_output",
                identifier="exec_command_output",
                sha256=hashlib.sha256(json.dumps(out_data).encode("utf-8")).hexdigest(),
                data=out_data,
            )
        )

        exit_data = {
            "exit_code": self.exit_code,
            "execution_succeeded": bool(self.exit_code == 0),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="process_exit",
                identifier="execution_exit_code",
                sha256=hashlib.sha256(json.dumps(exit_data).encode("utf-8")).hexdigest(),
                data=exit_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.stdout_output = ""
        self.stderr_output = ""
        self.exit_code = -1
        return True
