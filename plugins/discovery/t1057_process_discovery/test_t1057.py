import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import ProcessDiscovery


def test_t1057_process_discovery_success():
    plugin = ProcessDiscovery(parameters={"max_processes_to_inspect": 20})
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1057")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1057"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    identifiers = [e["identifier"] for e in res["evidence"]]
    assert "process_summary" in identifiers
    assert "process_list_digest" in identifiers

    # Verify process count is bounded
    summary_art = next(e for e in res["evidence"] if e["identifier"] == "process_summary")
    assert summary_art["data"]["process_count"] <= 20
    assert summary_art["data"]["process_count"] > 0
