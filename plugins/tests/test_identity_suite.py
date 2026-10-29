import json
import os
import sys
import pytest

# Ensure SDK is in sys.path
SDK_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python"))
if SDK_PATH not in sys.path:
    sys.path.insert(0, SDK_PATH)

from plugins.credential_access.t1558_003_kerberoasting_canary.plugin import KerberoastingCanaryProbe
from plugins.credential_access.t1558_004_asreproast_audit.plugin import ASREPRoastAudit
from plugins.discovery.t1087_002_domain_accounts.plugin import DomainAccountDiscovery
from plugins.discovery.t1069_002_domain_groups.plugin import DomainGroupsAudit
from plugins.credential_access.t1557_001_llmnr_passive_probe.plugin import LLMNRPassiveProbe
from plugins.credential_access.t1558_001_golden_ticket_detect.plugin import GoldenTicketDetectionCanary
from plugins.defense_evasion.t1484_001_gpo_permissions_audit.plugin import GPOPermissionsAudit
from plugins.credential_access.t1003_002_sam_registry_audit.plugin import SAMRegistryAccessAudit
from plugins.credential_access.t1556_delegation_audit.plugin import KerberosDelegationAudit

IDENTITY_PLUGINS = [
    ("T1558.003", KerberoastingCanaryProbe, {"target_spn": "MSSQLSvc/db01.canary:1433", "simulate_in_memory": True}),
    ("T1558.004", ASREPRoastAudit, {"target_domain": "domain.local", "simulate_in_memory": True}),
    ("T1087.002", DomainAccountDiscovery, {"max_accounts": 10, "simulate_in_memory": True}),
    ("T1069.002", DomainGroupsAudit, {"target_tier0_groups": "Domain Admins,Enterprise Admins", "simulate_in_memory": True}),
    ("T1557.001", LLMNRPassiveProbe, {"listen_duration_seconds": 1, "simulate_in_memory": True}),
    ("T1558.001", GoldenTicketDetectionCanary, {"canary_realm": "CANARY.LOCAL", "simulate_in_memory": True}),
    ("T1484.001", GPOPermissionsAudit, {"sysvol_path": "\\\\domain.local\\sysvol", "simulate_in_memory": True}),
    ("T1003.002", SAMRegistryAccessAudit, {"audit_target": "HKLM\\SAM", "simulate_in_memory": True}),
    ("T1556", KerberosDelegationAudit, {"domain": "domain.local", "simulate_in_memory": True}),
]

@pytest.mark.parametrize("tech_id,plugin_cls,params", IDENTITY_PLUGINS)
def test_identity_plugin_lifecycle_and_zero_residue(tech_id, plugin_cls, params):
    """
    Verifies that Active Directory & Identity plugins execute safely,
    enforce zero-byte dumping, clear memory in-situ, and produce valid evidence artifacts.
    """
    plugin = plugin_cls(parameters=params)
    assert plugin.pre_check() is True, f"pre_check failed for {tech_id}"

    task_id = f"task-identity-test-{tech_id.lower().replace('.', '_')}"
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

        # Verify no actual credential dump or raw password hash leakage
        ev_str = json.dumps(ev.get("data", {})).lower()
        assert "password_hash" not in ev_str or "dump_extracted" not in ev_str
        assert "aad3b435b51404eeaad3b435b51404ee" not in ev_str  # Empty NTLM hash or real hash dump

@pytest.mark.parametrize("tech_id,plugin_cls,params", IDENTITY_PLUGINS)
def test_identity_plugin_idempotence(tech_id, plugin_cls, params):
    """
    Verifies back-to-back idempotency across all Active Directory & Identity plugins.
    """
    p1 = plugin_cls(parameters=params)
    res1 = json.loads(p1.run_safe(f"task-id-cycle1-{tech_id}"))
    assert res1["cleanup_success"] is True

    p2 = plugin_cls(parameters=params)
    res2 = json.loads(p2.run_safe(f"task-id-cycle2-{tech_id}"))
    assert res2["cleanup_success"] is True
    assert res2["system_residue_detected"] is False
    assert res2["status"] == res1["status"]
