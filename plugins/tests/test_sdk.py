import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../discovery/t1082_system_info")))

from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact
from plugin import SystemInfoDiscovery


class MockFailingPrecheckPlugin(SecurityValidationPlugin):
    def pre_check(self) -> bool:
        return False

    def execute(self) -> str:
        return "SUCCESS"

    def gather_evidence(self):
        return []

    def cleanup(self) -> bool:
        return True


def test_t1082_plugin_run_safe():
    plugin = SystemInfoDiscovery()
    raw_json = plugin.run_safe("test-t1082")
    data = json.loads(raw_json)

    assert data["plugin_id"] == "test-t1082"
    assert data["status"] == "SUCCESS"
    assert data["cleanup_success"] is True
    assert data["system_residue_detected"] is False
    assert len(data["evidence"]) >= 1
    assert data["evidence"][0]["identifier"] == "uname_enumeration"
    assert len(data["evidence"][0]["sha256"]) == 64


def test_precheck_failure_uniform_schema():
    plugin = MockFailingPrecheckPlugin()
    raw_json = plugin.run_safe("test-failing-precheck")
    data = json.loads(raw_json)

    # Must contain full uniform schema
    assert data["plugin_id"] == "test-failing-precheck"
    assert data["status"] == "PRECHECK_FAILED"
    assert "start_time" in data
    assert "end_time" in data
    assert "duration_ms" in data
    assert "cleanup_success" in data
    assert "system_residue_detected" in data
    assert data["evidence"] == []
