import hashlib
import platform
import subprocess
from typing import List
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class CronScheduledTaskValidation(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1053.003: Scheduled Task/Job: Cron.
    Simulates malicious scheduled task persistence by adding a benign tagged comment
    to the current user's crontab, validating EDR persistence alerts, and executing
    a 100% idempotent rollback restoring exact pre-test state.
    """

    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.original_crontab = None
        self.probe_tag = self.parameters.get("cron_comment_tag", "# rico_cron_validation_probe")
        self.cron_created = False
        self.pre_digest = ""
        self.post_digest = ""

    def pre_check(self) -> bool:
        if platform.system().lower() != "linux":
            return False
        # Check if crontab binary is available
        res = subprocess.run(["which", "crontab"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return res.returncode == 0

    def execute(self) -> str:
        # 1. Backup original crontab
        res_list = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res_list.returncode == 0:
            self.original_crontab = res_list.stdout
        else:
            # No existing crontab
            self.original_crontab = ""

        self.pre_digest = hashlib.sha256(self.original_crontab.encode("utf-8")).hexdigest()

        # 2. Append benign probe comment line (does not execute any binary)
        new_crontab = self.original_crontab
        if new_crontab and not new_crontab.endswith("\n"):
            new_crontab += "\n"
        new_crontab += f"{self.probe_tag}\n"

        res_install = subprocess.run(
            ["crontab", "-"],
            input=new_crontab,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        if res_install.returncode == 0:
            self.cron_created = True
            self.post_digest = hashlib.sha256(new_crontab.encode("utf-8")).hexdigest()
            return "SUCCESS"
        else:
            return "FAILED"

    def gather_evidence(self) -> List[EvidenceArtifact]:
        evidence = []

        status_text = f"Cron entry created: {self.cron_created}"
        status_digest = hashlib.sha256(status_text.encode("utf-8")).hexdigest()
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="cron_creation_status",
                sha256=status_digest,
                data={
                    "created": self.cron_created,
                    "tag": self.probe_tag,
                    "status_text": status_text,
                },
            )
        )

        digest_data = {
            "pre_execution_sha256": self.pre_digest,
            "post_execution_sha256": self.post_digest,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="cron_pre_and_post_digest",
                sha256=self.post_digest or self.pre_digest,
                data=digest_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        """
        100% Idempotent rollback:
        Restores user crontab to exact pre-execution state.
        Verifies no probe lines remain.
        """
        if self.original_crontab is None:
            return True

        if self.original_crontab == "":
            # Had no crontab previously; remove it
            subprocess.run(["crontab", "-r"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        else:
            # Restore original text
            subprocess.run(["crontab", "-"], input=self.original_crontab, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        # Verification check: Ensure probe tag is not present in crontab -l
        verify_res = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if verify_res.returncode == 0 and self.probe_tag in verify_res.stdout:
            # Residue remained!
            return False

        # Reset in-memory buffers
        self.original_crontab = None
        self.cron_created = False
        return True
