import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import ImpairDefensesSimulation


def test_t1562_001_impair_defenses_success():
    plugin = ImpairDefensesSimulation()
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1562-001")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1562-001"
    assert res["status"] in ("SUCCESS", "BLOCKED_BY_DEFENSE")
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    identifiers = [e["identifier"] for e in res["evidence"]]
    assert "defense_audit_status" in identifiers
    assert "impairment_attempt_telemetry" in identifiers
