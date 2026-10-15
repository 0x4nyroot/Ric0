import hashlib
import platform
import subprocess
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class UnixShellExecution(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1059.004: Command and Scripting Interpreter: Unix Shell.
    Spawns an interactive or non-interactive POSIX shell (/bin/sh) executing a controlled
    benign probe to validate EDR process tree tracking and shell telemetry ingestion.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.stdout = ""
        self.stderr = ""
        self.returncode = -1

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        cmd = self.parameters.get("command_probe", "echo 'rico_exec_probe' | tr a-z A-Z")

        # Disallow dangerous shell characters / destructive commands
        dangerous = ["rm -rf", "mkfs", "dd if=", ":(){ :|:& };:"]
        for d in dangerous:
            if d in cmd:
                return "BLOCKED_BY_DEFENSE"

        res = subprocess.run(
            ["/bin/sh", "-c", cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.stdout = res.stdout.strip()
        self.stderr = res.stderr.strip()
        self.returncode = res.returncode

        return "SUCCESS" if res.returncode == 0 else "FAILED"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        stdout_digest = hashlib.sha256(self.stdout.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="shell_stdout",
                sha256=stdout_digest,
                data={"output": self.stdout, "length": len(self.stdout)},
            )
        )

        telemetry_data = {
            "returncode": self.returncode,
            "has_stderr": len(self.stderr) > 0,
            "stderr": self.stderr,
        }
        telem_digest = hashlib.sha256(str(self.returncode).encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="shell_execution_telemetry",
                sha256=telem_digest,
                data=telemetry_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.stdout = ""
        self.stderr = ""
        self.returncode = -1
        return True
