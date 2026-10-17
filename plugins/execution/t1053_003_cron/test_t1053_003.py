import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import CronScheduledTaskValidation


def test_t1053_003_cron_lifecycle_and_idempotent_cleanup():
    params = {"cron_comment_tag": "# test_rico_cron_probe_temp"}
    plugin = CronScheduledTaskValidation(parameters=params)

    # If crontab is not available on test machine, pre-check should be False
    if not plugin.pre_check():
        raw_json = plugin.run_safe("test-mitre-t1053-003")
        res = json.loads(raw_json)
        assert res["status"] == "PRECHECK_FAILED"
        return

    raw_json = plugin.run_safe("test-mitre-t1053-003")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1053-003"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    creation_art = next(e for e in res["evidence"] if e["identifier"] == "cron_creation_status")
    assert creation_art["data"]["created"] is True
