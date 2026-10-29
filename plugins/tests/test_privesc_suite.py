import json
import os
import sys
import pytest

# Ensure SDK is in sys.path
SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from plugins.privilege_escalation.t1548_003_sudo_rights.plugin import SudoRightsAudit
from plugins.privilege_escalation.t1548_001_linux_capabilities.plugin import LinuxCapabilitiesAudit
from plugins.privilege_escalation.t1548_002_uac_token.plugin import WindowsUACTokenAudit
from plugins.privilege_escalation.t1055_process_injection_audit.plugin import ProcessInjectionHandleAudit
from plugins.privilege_escalation.t1574_006_ld_preload_audit.plugin import DynamicLinkerPreloadAudit
from plugins.privilege_escalation.t1068_kernel_vuln_audit.plugin import KernelVulnerabilityAudit
from plugins.privilege_escalation.t1543_001_service_hijack_audit.plugin import WindowsServiceHijackAudit

PRIVESC_PLUGINS = [
    ("T1548.003", SudoRightsAudit, {"check_nopasswd_only": True}),
    ("T1548.001", LinuxCapabilitiesAudit, {"inspect_current_capeff": True}),
    ("T1548.002", WindowsUACTokenAudit, {"simulate_on_linux": True}),
    ("T1055", ProcessInjectionHandleAudit, {"target_pid": 0}),
    ("T1574.006", DynamicLinkerPreloadAudit, {"check_etc_preload": True}),
    ("T1068", KernelVulnerabilityAudit, {"check_dirty_pipe": True}),
    ("T1543.001", WindowsServiceHijackAudit, {"simulate_on_linux": True}),
]

@pytest.mark.parametrize("tech_id,plugin_cls,params", PRIVESC_PLUGINS)
def test_privesc_plugin_lifecycle_and_zero_residue(tech_id, plugin_cls, params):
    """
    Verifies that privilege escalation plugins safely run under unprivileged user execution,
    guaranteeing mandatory cleanup and zero residual changes.
    """
    plugin = plugin_cls(parameters=params)
    assert plugin.pre_check() is True, f"pre_check failed for {tech_id}"

    task_id = f"task-privesc-test-{tech_id.lower().replace('.', '_')}"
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

@pytest.mark.parametrize("tech_id,plugin_cls,params", PRIVESC_PLUGINS)
def test_privesc_plugin_idempotence(tech_id, plugin_cls, params):
    """
    Verifies back-to-back double cycle execution for all privilege escalation plugins.
    """
    p1 = plugin_cls(parameters=params)
    res1 = json.loads(p1.run_safe(f"task-cycle1-{tech_id}"))
    assert res1["cleanup_success"] is True

    p2 = plugin_cls(parameters=params)
    res2 = json.loads(p2.run_safe(f"task-cycle2-{tech_id}"))
    assert res2["cleanup_success"] is True
    assert res2["system_residue_detected"] is False
    assert res2["status"] == res1["status"]
