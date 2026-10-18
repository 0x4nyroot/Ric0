import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import SystemInfoDiscovery


def test_t1082_full_execution_and_evidence():
    plugin = SystemInfoDiscovery(parameters={"inspect_cpu_info": True, "inspect_os_release": True})
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1082")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1082"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    identifiers = [e["identifier"] for e in res["evidence"]]
    assert "uname_enumeration" in identifiers
    if os.path.exists("/proc/cpuinfo"):
        assert "cpu_info" in identifiers
    if os.path.exists("/etc/os-release"):
        assert "os_release" in identifiers

    # Verify SHA-256 integrity of all artifacts
    for e in res["evidence"]:
        assert len(e["sha256"]) == 64


def test_t1082_selective_parameters():
    params = {"inspect_cpu_info": False, "inspect_os_release": False}
    plugin = SystemInfoDiscovery(parameters=params)
    raw_json = plugin.run_safe("test-mitre-t1082-selective")
    res = json.loads(raw_json)

    assert res["status"] == "SUCCESS"
    identifiers = [e["identifier"] for e in res["evidence"]]
    assert "uname_enumeration" in identifiers
    assert "cpu_info" not in identifiers
    assert "os_release" not in identifiers
