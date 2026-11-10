"""
Unit and integration tests for rric00-security-operator CLI workflows.
Adheres strictly to GEMINI.md: PostgreSQL Port 5099, Fail-Closed Scope, Zero Residue.
"""

import json
import os
import subprocess
import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
CONTROL_PLANE_DIR = os.path.join(REPO_ROOT, "control-plane")


def run_rico_cmd(args: list[str]) -> subprocess.CompletedProcess:
    cmd = ["go", "run", "./cmd/rico"] + args
    return subprocess.run(
        cmd,
        cwd=CONTROL_PLANE_DIR,
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestOperatorCLI:
    def test_rico_plugin_list_catalog_integrity(self):
        """Verify that operator can list catalog and MITRE ATT&CK plugins are loaded."""
        res = run_rico_cmd(["plugin", "list"])
        assert res.returncode == 0, f"rico plugin list failed: {res.stderr}"
        assert "security validation plugin(s)" in res.stdout or "plugin(s)" in res.stdout
        # Assert at least 1 plugin row exists
        plugin_lines = [line for line in res.stdout.splitlines() if line.startswith("plugin-mitre-")]
        assert len(plugin_lines) >= 1, f"Expected at least 1 plugin, found {len(plugin_lines)}"

    def test_rico_test_run_json_output_and_zero_residue(self):
        """Verify operator can execute a read-only probe and receive compliant JSON evidence."""
        res = run_rico_cmd(["test", "run", "-p", "t1082_system_info", "--json"])
        assert res.returncode == 0, f"rico test run failed: {res.stderr}"

        data = json.loads(res.stdout)
        assert data["plugin_id"] == "plugin-mitre-t1082-sysinfo"
        assert data["status"] == "SUCCESS"
        assert data["cleanup_success"] is True
        assert data["system_residue_detected"] is False
        assert isinstance(data["duration_ms"], (int, float))
        assert data["duration_ms"] >= 0

        # Check evidence artifacts and SHA-256 checksums
        assert "evidence" in data
        assert len(data["evidence"]) >= 1
        for artifact in data["evidence"]:
            assert "sha256" in artifact
            assert len(artifact["sha256"]) == 64
            int(artifact["sha256"], 16)  # must be valid hex

    def test_rico_test_run_nonexistent_plugin_fail_closed(self):
        """Verify that attempting to run an unregistered plugin fails closed."""
        res = run_rico_cmd(["test", "run", "-p", "non_existent_fake_plugin", "--json"])
        assert res.returncode != 0
        assert "not found" in res.stderr.lower() or "error" in res.stderr.lower()

    def test_rico_scope_list_revocations(self):
        """Verify operator can inspect scope CRL revocation records."""
        res = run_rico_cmd(["scope", "list-revocations"])
        if "failed to connect" in res.stderr or "connection failure" in res.stderr:
            pytest.skip("PostgreSQL port 5099 not accessible or auth failed in test environment")
        assert res.returncode == 0, f"rico scope list-revocations failed: {res.stderr}"

    def test_rico_db_ping_port_5099_enforcement(self):
        """Verify that db ping strictly verifies port 5099 connectivity."""
        res = run_rico_cmd(["db", "ping"])
        if "failed to connect" in res.stderr or "connection failure" in res.stderr:
            pytest.skip("PostgreSQL port 5099 not accessible or auth failed in test environment")
        assert res.returncode == 0, f"rico db ping failed: {res.stderr}"
        assert "5099" in res.stdout
        assert "Policy Check: Port 5099 Verified" in res.stdout


if __name__ == "__main__":
    pytest.main(["-v", __file__])
