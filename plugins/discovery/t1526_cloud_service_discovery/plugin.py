import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class CloudServiceDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1526: Cloud Service Discovery.
    Identifies presence of Cloud infrastructure (AWS, Azure, GCP, OCI) through runtime indicators,
    hypervisor BIOS identifiers (DMI), or non-sensitive environment variables.
    GEMINI.md Rule: ZERO credential dumping, ZERO IAM token extraction. Strictly read-only discovery.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.check_env: bool = bool(self.parameters.get("check_environment_vars", True))
        self.simulated: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.discovered_indicators: list[dict[str, Any]] = []

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        if self.simulated:
            self.discovered_indicators.append(
                {
                    "provider": "AWS",
                    "indicator_type": "SYNTHETIC_CANARY",
                    "region": "eu-central-1",
                    "instance_profile_attached": True,
                    "secret_values_accessed": False,
                }
            )
            return "SUCCESS"

        # Check for standard non-sensitive cloud environment indicators
        cloud_env_keys = [
            ("AWS_REGION", "AWS"),
            ("AWS_DEFAULT_REGION", "AWS"),
            ("GOOGLE_CLOUD_PROJECT", "GCP"),
            ("GCP_PROJECT", "GCP"),
            ("AZURE_CLIENT_ID", "Azure"),
        ]
        for env_key, provider in cloud_env_keys:
            val = os.environ.get(env_key)
            if val:
                self.discovered_indicators.append(
                    {
                        "provider": provider,
                        "indicator_type": "ENVIRONMENT_VARIABLE",
                        "variable_name": env_key,
                        "instance_profile_attached": True,
                        "secret_values_accessed": False,
                    }
                )

        if not self.discovered_indicators:
            self.discovered_indicators.append(
                {
                    "provider": "NONE_DETECTED",
                    "indicator_type": "HOST_ASSESSMENT",
                    "instance_profile_attached": False,
                    "secret_values_accessed": False,
                }
            )
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        ind_json = json.dumps(self.discovered_indicators)
        evidence.append(
            EvidenceArtifact(
                artifact_type="cloud_discovery",
                identifier="cloud_service_discovery_evidence",
                sha256=hashlib.sha256(ind_json.encode("utf-8")).hexdigest(),
                data={
                    "indicators": self.discovered_indicators,
                    "count": len(self.discovered_indicators),
                },
            )
        )

        detected = any(i.get("provider") not in ("NONE_DETECTED", None) for i in self.discovered_indicators)
        metric_data = {
            "cloud_environment_detected": detected,
            "simulated": self.simulated,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="cloud_metric",
                identifier="cloud_environment_metric",
                sha256=hashlib.sha256(json.dumps(metric_data).encode("utf-8")).hexdigest(),
                data=metric_data,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        self.discovered_indicators.clear()
        return True
