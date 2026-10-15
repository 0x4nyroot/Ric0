import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import FileDirectoryDiscovery


def test_t1083_file_discovery_success():
    plugin = FileDirectoryDiscovery(parameters={"scan_suid_binaries": True})
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1083")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1083"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    identifiers = [e["identifier"] for e in res["evidence"]]
    assert "sensitive_paths_status" in identifiers
    assert "suid_binaries_summary" in identifiers

    # /etc/passwd should exist
    sens_art = next(e for e in res["evidence"] if e["identifier"] == "sensitive_paths_status")
    assert "/etc/passwd" in sens_art["data"]
    assert sens_art["data"]["/etc/passwd"]["exists"] is True
