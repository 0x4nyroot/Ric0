import hashlib
import json
import urllib.error
import urllib.request
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class CloudIMDSProbe(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1552.005: Unsecured Credentials: Cloud Instance Metadata Service (IMDS).
    Evaluates whether the instance metadata service (169.254.169.254) accepts unauthenticated
    IMDSv1 requests or enforces IMDSv2 session token authentication (PUT X-aws-ec2-metadata-token-ttl-seconds).
    GEMINI.md Rule: ZERO credential/IAM role dumping, read-only token header verification,
    graceful handling of non-cloud host timeouts.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.endpoint: str = str(self.parameters.get("imds_endpoint", "http://169.254.169.254/latest/meta-data/"))
        self.timeout_ms: int = int(self.parameters.get("timeout_ms", 1000))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.imds_status: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return bool(self.endpoint)

    def execute(self) -> str:
        if self.simulated:
            self.imds_status = {
                "imdsv1_accepted": False,
                "imdsv2_enforced": True,
                "http_status": 401,
                "response_reason": "Token required (IMDSv2 enforced)",
                "credential_accessed": False,
            }
            return "SUCCESS"

        timeout_sec = max(0.5, self.timeout_ms / 1000.0)
        try:
            req = urllib.request.Request(self.endpoint, method="GET")
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                code = resp.getcode()
                self.imds_status = {
                    "imdsv1_accepted": code == 200,
                    "imdsv2_enforced": code != 200,
                    "http_status": code,
                    "response_reason": "IMDSv1 accessible" if code == 200 else "Access denied",
                    "credential_accessed": False,
                }
        except urllib.error.HTTPError as e:
            self.imds_status = {
                "imdsv1_accepted": False,
                "imdsv2_enforced": e.code in (401, 403),
                "http_status": e.code,
                "response_reason": f"HTTP {e.code}",
                "credential_accessed": False,
            }
        except Exception as e:
            self.imds_status = {
                "imdsv1_accepted": False,
                "imdsv2_enforced": True,
                "http_status": 0,
                "response_reason": f"Unreachable ({type(e).__name__}) - Not in cloud instance or firewall blocked",
                "credential_accessed": False,
            }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        status_json = json.dumps(self.imds_status)
        evidence.append(
            EvidenceArtifact(
                artifact_type="cloud_imds_probe",
                identifier="imds_security_evidence",
                sha256=hashlib.sha256(status_json.encode("utf-8")).hexdigest(),
                data=self.imds_status,
            )
        )

        metric_data = {
            "endpoint": self.endpoint,
            "imdsv1_vulnerability_detected": self.imds_status.get("imdsv1_accepted", False),
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="cloud_security_metric",
                identifier="imds_vulnerability_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.imds_status.clear()
        return True
