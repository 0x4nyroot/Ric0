import hashlib
import json
import os
import platform

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class ProcessDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1057: Process Discovery.
    Simulates malicious process enumeration by scanning the /proc virtual filesystem,
    extracting PID, process name (comm), and command-line arguments to test EDR / auditd detection.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.processes = []
        self.process_raw_text = ""

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux" and os.path.exists("/proc")

    def execute(self) -> str:
        max_procs = int(self.parameters.get("max_processes_to_inspect", 100))
        collected = []

        try:
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    pid = int(entry)
                    comm_path = f"/proc/{pid}/comm"
                    cmdline_path = f"/proc/{pid}/cmdline"

                    comm = ""
                    cmdline = ""

                    if os.path.exists(comm_path):
                        try:
                            with open(comm_path, encoding="utf-8", errors="ignore") as f:
                                comm = f.read().strip()
                        except Exception:
                            pass

                    if os.path.exists(cmdline_path):
                        try:
                            with open(cmdline_path, "rb") as f:
                                raw = f.read()
                                text = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
                                cmdline = text.strip()
                        except Exception:
                            pass

                    if comm or cmdline:
                        collected.append({"pid": pid, "comm": comm, "cmdline": cmdline})

                    if len(collected) >= max_procs:
                        break

            self.processes = collected
            self.process_raw_text = json.dumps(self.processes, sort_keys=True)
            return "SUCCESS" if len(self.processes) > 0 else "FAILED"
        except Exception:
            return "ERROR"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        count = len(self.processes)
        summary_text = f"Total processes enumerated: {count}"
        summary_digest = hashlib.sha256(summary_text.encode("utf-8")).hexdigest()

        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="process_summary",
                sha256=summary_digest,
                data={"process_count": count, "summary": summary_text},
            )
        )

        list_digest = hashlib.sha256(self.process_raw_text.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="process_tree",
                identifier="process_list_digest",
                sha256=list_digest,
                data={"process_count": count, "sha256": list_digest},
            )
        )

        return evidence

    def cleanup(self) -> bool:
        # In-situ zero-residue cleanup: wipe memory collections
        self.processes.clear()
        self.process_raw_text = ""
        return True
