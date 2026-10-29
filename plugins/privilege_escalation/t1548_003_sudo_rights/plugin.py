import hashlib
import json
import platform
import re
import subprocess
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class SudoRightsAudit(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1548.003: Sudo and Sudo Caching.
    Audits sudo rights non-interactively ('sudo -n -l') without prompting for passwords.
    Identifies NOPASSWD directives, wildcard commands, and dangerous env_keep rules.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.raw_output: str = ""
        self.nopasswd_binaries: list[str] = []
        self.env_keep_vars: list[str] = []
        self.password_required: bool = False

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        try:
            res = subprocess.run(
                ["sudo", "-n", "-l"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.raw_output = res.stdout.strip()

            if res.returncode != 0:
                # Password required or sudo not permitted non-interactively
                self.password_required = True
                stderr = res.stderr.strip()
                self.raw_output = f"NON_INTERACTIVE_RESTRICTED: {stderr}" if stderr else "NON_INTERACTIVE_RESTRICTED"

            # Parse NOPASSWD and env_keep
            for line in self.raw_output.splitlines():
                line_clean = line.strip()
                if "NOPASSWD:" in line_clean:
                    parts = line_clean.split("NOPASSWD:")
                    if len(parts) > 1:
                        bins = [b.strip() for b in parts[1].split(",") if b.strip()]
                        self.nopasswd_binaries.extend(bins)
                if "env_keep" in line_clean:
                    matches = re.findall(r'env_keep\s*\+?=\s*["\']?([^"\']+)["\']?', line_clean)
                    for m in matches:
                        self.env_keep_vars.extend([v.strip() for v in m.split() if v.strip()])

            return "SUCCESS"
        except subprocess.TimeoutExpired:
            self.raw_output = "SUDO_TIMEOUT"
            return "SUCCESS"
        except FileNotFoundError:
            self.raw_output = "SUDO_BINARY_NOT_FOUND"
            return "SUCCESS"
        except Exception as e:
            self.raw_output = f"ERROR: {str(e)}"
            return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        out_digest = hashlib.sha256(self.raw_output.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="command_output",
                identifier="sudo_l_output",
                sha256=out_digest,
                data={
                    "output": self.raw_output,
                    "password_required": self.password_required,
                },
            )
        )

        nopasswd_json = json.dumps(self.nopasswd_binaries)
        evidence.append(
            EvidenceArtifact(
                artifact_type="parsed_rules",
                identifier="nopasswd_binaries",
                sha256=hashlib.sha256(nopasswd_json.encode("utf-8")).hexdigest(),
                data={"count": len(self.nopasswd_binaries), "binaries": self.nopasswd_binaries},
            )
        )

        env_json = json.dumps(self.env_keep_vars)
        evidence.append(
            EvidenceArtifact(
                artifact_type="parsed_env",
                identifier="env_keep_variables",
                sha256=hashlib.sha256(env_json.encode("utf-8")).hexdigest(),
                data={"count": len(self.env_keep_vars), "variables": self.env_keep_vars},
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.raw_output = ""
        self.nopasswd_binaries.clear()
        self.env_keep_vars.clear()
        self.password_required = False
        return True
