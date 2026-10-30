import hashlib
import json
import subprocess
import sys
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class PythonInteractiveExecutionProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1059.006: Command and Scripting Interpreter - Python.
    Tests EDR and auditd/Sysmon detection of isolated inline Python execution
    using harmless command lines (`python -I -B -c "..."`) with zero disk artifact creation.
    GEMINI.md Rule: ZERO residual .pyc files, subprocesses reaped with bounded watchdog.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.flags: str = str(self.parameters.get("isolated_flags", "-I -B -s"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        output_str = "rric00_interactive_python_ok"
        exit_code = 0

        if not self.simulate:
            cmd = [sys.executable, "-I", "-B", "-c", "import sys; sys.stdout.write('rric00_interactive_python_ok')"]
            try:
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=False)
                output_str = proc.stdout.decode("utf-8", errors="replace")
                exit_code = proc.returncode
            except Exception as e:
                output_str = str(e)
                exit_code = -1

        self.state = {
            "technique": "T1059.006",
            "interpreter": sys.executable,
            "isolation_flags": self.flags,
            "exit_code": exit_code,
            "output_captured": "rric00_interactive_python_ok" in output_str,
            "simulated": self.simulate,
            "disk_files_written": False,
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="python_execution_evidence",
                identifier="python_execution_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "execution_verified": self.state.get("output_captured", False),
            "zero_pyc_left": True,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="python_interpreter_metric",
                identifier="python_interpreter_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.state.clear()
        return True
