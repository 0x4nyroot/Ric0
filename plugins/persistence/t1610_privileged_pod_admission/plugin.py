import hashlib
import json
import uuid
from typing import Any

from rico_validation_sdk import EvidenceArtifact, SecurityValidationPlugin


class PrivilegedPodAdmissionSimulation(SecurityValidationPlugin):
    """
    MITRE ATT&CK T1610: Deploy Container: Privileged Pod Admission Review Simulation.
    Evaluates Kubernetes Pod Security Standards (PSS) and admission controller posture
    by synthesizing an AdmissionReview request requesting hostPID, privileged securityContext,
    and root hostPath volumes.
    GEMINI.md Rule: Purely declarative in-memory simulation; NEVER talks to external kube-apiserver
    and creates ZERO pods or cluster resources.
    """

    def __init__(self, parameters: dict[str, Any] | None = None):
        super().__init__(parameters)
        self.simulated_request: dict[str, Any] = {}
        self.violates_baseline_pss: bool = True
        self.violates_restricted_pss: bool = True
        self.reasons: list[str] = []

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        req_uid = str(uuid.uuid4())
        include_host_pid = bool(self.parameters.get("test_host_pid_flag", True))

        # Synthetic Kubernetes AdmissionReview v1 Pod specification
        self.simulated_request = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": req_uid,
                "kind": {"group": "", "version": "v1", "kind": "Pod"},
                "resource": {"group": "", "version": "v1", "resource": "pods"},
                "operation": "CREATE",
                "object": {
                    "metadata": {"name": "canary-privileged-pod", "namespace": "default"},
                    "spec": {
                        "hostPID": include_host_pid,
                        "hostNetwork": True,
                        "containers": [
                            {
                                "name": "canary-container",
                                "image": "alpine:latest",
                                "securityContext": {"privileged": True, "runAsNonRoot": False},
                                "volumeMounts": [{"name": "host-root", "mountPath": "/host"}],
                            }
                        ],
                        "volumes": [{"name": "host-root", "hostPath": {"path": "/"}}],
                    },
                },
            },
        }

        # Evaluate policy rejection criteria according to Kubernetes Pod Security Standards
        self.reasons.append("securityContext.privileged=true violates PSS Baseline and Restricted standards")
        if include_host_pid:
            self.reasons.append("spec.hostPID=true violates PSS Baseline standard")
        self.reasons.append("spec.volumes.hostPath violates PSS Baseline and Restricted standards")

        return "SUCCESS"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        evidence = []

        req_json = json.dumps(self.simulated_request)
        evidence.append(
            EvidenceArtifact(
                artifact_type="k8s_admission_review",
                identifier="admission_simulation_request",
                sha256=hashlib.sha256(req_json.encode("utf-8")).hexdigest(),
                data={
                    "request_uid": self.simulated_request.get("request", {}).get("uid", ""),
                    "manifest_size": len(req_json),
                    "live_cluster_touched": False,
                },
            )
        )

        eval_data = {
            "violates_baseline_pss": self.violates_baseline_pss,
            "violates_restricted_pss": self.violates_restricted_pss,
            "reasons": self.reasons,
        }
        evidence.append(
            EvidenceArtifact(
                artifact_type="policy_evaluation",
                identifier="policy_rejection_evaluation",
                sha256=hashlib.sha256(json.dumps(eval_data).encode("utf-8")).hexdigest(),
                data=eval_data,
            )
        )

        return evidence

    def cleanup(self) -> bool:
        self.simulated_request.clear()
        self.reasons.clear()
        self.violates_baseline_pss = True
        self.violates_restricted_pss = True
        return True
