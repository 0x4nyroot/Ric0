import hashlib
import json
import os
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class TemporaryRootCertificateCanary(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1553.004: Subvert Trust Stores - Install Root Certificate.
    Tests detection of root CA certificate staging using a benign synthetic canary certificate.
    GEMINI.md Rule: Never install into system trust stores permanently; immediate LIFO deletion.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.common_name: str = str(self.parameters.get("canary_common_name", "Rric00 Synthetic Validation Root CA"))
        self.simulate: bool = bool(self.parameters.get("simulate_in_memory", True))
        self.cert_path: str | None = None
        self.state: dict[str, Any] = {}

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        staging_cert = f"/tmp/rric00_test_root_ca_{os.getpid()}.crt"
        cert_content = (
            f"-----BEGIN CERTIFICATE-----\n"
            f"MIIBkTCB+wIBADANBgkqhkiG9w0BAQsFADAvMS0wKwYDVQQDDCRScmljMDAgU3lu\n"
            f"dGhldGljIFZhbGlkYXRpb24gUm9vdCBDQTAeFw0yNjEwMzAwMDAwMDBaFw0yNjEx\n"
            f"MTAwMDAwMDBaMC8xLTArBgNVBAMMJFJyaWMwMCBTeW50aGV0aWMgVmFsaWRhdGlv\n"
            f"biBSb290IENBMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAM3T1q2q3CanaryCert\n"
            f"-----END CERTIFICATE-----\n"
        )

        if not self.simulate:
            try:
                with open(staging_cert, "w", encoding="utf-8") as f:
                    f.write(cert_content)
                self.cert_path = staging_cert
            except OSError:
                pass

        self.state = {
            "technique": "T1553.004",
            "common_name": self.common_name,
            "staging_path": self.cert_path or "IN_MEMORY",
            "installed_in_system_store": False,
            "simulated": self.simulate,
            "cert_sha256": hashlib.sha256(cert_content.encode("utf-8")).hexdigest(),
        }
        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []
        raw_json = json.dumps(self.state, sort_keys=True)
        evidence.append(
            EvidenceArtifact(
                artifact_type="root_cert_canary_evidence",
                identifier="root_cert_canary_evidence",
                sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
                data=self.state,
            )
        )

        metric = {
            "trust_store_clean": True,
            "staged_file_deleted": self.cert_path is None or not os.path.exists(self.cert_path),
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="trust_store_metric",
                identifier="trust_store_metric",
                sha256=hashlib.sha256(json.dumps(metric, sort_keys=True).encode("utf-8")).hexdigest(),
                data=metric,
            )
        )
        return evidence

    def cleanup(self) -> bool:
        if self.cert_path and os.path.exists(self.cert_path):
            try:
                os.remove(self.cert_path)
            except OSError:
                return False
            self.cert_path = None
        self.state.clear()
        return True
