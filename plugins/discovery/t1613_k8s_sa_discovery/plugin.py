import hashlib
import json
import os
import platform
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class KubernetesServiceAccountDiscovery(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1613: Container and Resource Discovery: Kubernetes ServiceAccount Discovery.
    Audits presence and permissions of mounted ServiceAccount tokens (/var/run/secrets/kubernetes.io/serviceaccount/).
    GEMINI.md Rule: NEVER extracts or dumps raw JWT token to disk or stdout; records presence and structural metadata only.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.sa_dir: str = str(self.parameters.get("sa_token_dir", "/var/run/secrets/kubernetes.io/serviceaccount"))
        self.token_present: bool = False
        self.ca_present: bool = False
        self.namespace: str = "none"
        self.token_header_type: str = "none"

    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        token_path = os.path.join(self.sa_dir, "token")
        ca_path = os.path.join(self.sa_dir, "ca.crt")
        ns_path = os.path.join(self.sa_dir, "namespace")

        if os.path.exists(token_path) and os.path.isfile(token_path):
            self.token_present = True
            try:
                # Inspect first 16 bytes for standard JWT header 'eyJ' without reading payload
                with open(token_path, "rb") as f:
                    lead = f.read(16)
                    if lead.startswith(b"eyJ"):
                        self.token_header_type = "jwt_bearer"
            except Exception:
                pass

        if os.path.exists(ca_path) and os.path.isfile(ca_path):
            self.ca_present = True

        if os.path.exists(ns_path) and os.path.isfile(ns_path):
            try:
                with open(ns_path, encoding="utf-8", errors="ignore") as f:
                    self.namespace = f.read().strip()[:64]
            except Exception:
                self.namespace = "read_error"

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        token_data = {
            "token_present": self.token_present,
            "ca_present": self.ca_present,
            "token_header_type": self.token_header_type,
            "raw_token_persisted": False,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="k8s_secret",
                identifier="sa_token_presence",
                sha256=hashlib.sha256(json.dumps(token_data).encode("utf-8")).hexdigest(),
                data=token_data,
            )
        )

        ns_data = {
            "namespace": self.namespace,
            "in_cluster": self.token_present,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="k8s_metadata",
                identifier="namespace_info",
                sha256=hashlib.sha256(json.dumps(ns_data).encode("utf-8")).hexdigest(),
                data=ns_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.token_present = False
        self.ca_present = False
        self.namespace = "none"
        self.token_header_type = "none"
        return True
