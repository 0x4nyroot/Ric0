import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import IndicatorRemovalFileDeletion


def test_t1070_004_file_deletion_success():
    plugin = IndicatorRemovalFileDeletion(parameters={"target_directory": "/tmp"})
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1070-004")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1070-004"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    del_art = next(e for e in res["evidence"] if e["identifier"] == "file_deletion_verification")
    assert del_art["data"]["deleted"] is True
