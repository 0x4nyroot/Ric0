import json
import os
import sys
import pytest

# Ensure SDK is in sys.path
SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from plugins.privilege_escalation.t1611_container_escape_audit.plugin import ContainerEscapeAudit
from plugins.lateral_movement.t1021_006_kubelet_probe.plugin import KubeletAPIProbe
from plugins.discovery.t1613_k8s_sa_discovery.plugin import KubernetesServiceAccountDiscovery
from plugins.execution.t1609_container_exec_probe.plugin import ContainerExecProbe
from plugins.persistence.t1610_privileged_pod_admission.plugin import PrivilegedPodAdmissionSimulation

CONTAINER_PLUGINS = [
    ("T1611", ContainerEscapeAudit, {"check_docker_socket": True}),
    ("T1021.006", KubeletAPIProbe, {"target_host": "127.0.0.1", "target_port": 10250, "timeout_seconds": 1}),
    ("T1613", KubernetesServiceAccountDiscovery, {"sa_token_dir": "/tmp/non_existent_k8s_sa"}),
    ("T1609", ContainerExecProbe, {"canary_command": "echo 'canary_test'"}),
    ("T1610", PrivilegedPodAdmissionSimulation, {"simulate_admission_review": True}),
]

@pytest.mark.parametrize("tech_id,plugin_cls,params", CONTAINER_PLUGINS)
def test_container_plugin_lifecycle_and_graceful_handling(tech_id, plugin_cls, params):
    """
    Verifies that container & k8s probes safely run and gracefully report non-container
    state on standard hosts without crashing or triggering false positives.
    """
    plugin = plugin_cls(parameters=params)
    assert plugin.pre_check() is True, f"pre_check failed for {tech_id}"

    task_id = f"task-container-test-{tech_id.lower().replace('.', '_')}"
    raw_res = plugin.run_safe(task_id)
    assert raw_res is not None

    res = json.loads(raw_res)
    assert res["plugin_id"] == task_id
    assert res["status"] in ("SUCCESS", "FAILED")
    assert res["cleanup_success"] is True, f"Cleanup failed for {tech_id}"
    assert res["system_residue_detected"] is False, f"Residue detected for {tech_id}"

    assert len(res["evidence"]) > 0, f"No evidence generated for {tech_id}"
    for ev in res["evidence"]:
        assert len(ev["sha256"]) == 64, f"Invalid SHA-256 for {tech_id}: {ev['sha256']}"

@pytest.mark.parametrize("tech_id,plugin_cls,params", CONTAINER_PLUGINS)
def test_container_plugin_idempotence(tech_id, plugin_cls, params):
    """
    Verifies back-to-back idempotency across all container and kubernetes probes.
    """
    p1 = plugin_cls(parameters=params)
    res1 = json.loads(p1.run_safe(f"task-cycle1-{tech_id}"))
    assert res1["cleanup_success"] is True

    p2 = plugin_cls(parameters=params)
    res2 = json.loads(p2.run_safe(f"task-cycle2-{tech_id}"))
    assert res2["cleanup_success"] is True
    assert res2["system_residue_detected"] is False
    assert res2["status"] == res1["status"]
