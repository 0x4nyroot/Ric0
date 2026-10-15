import json
import os
import signal
import sys
import time
from typing import List

# Ensure SDK is in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python")))

from rico_validation_sdk.base import (
    SecurityValidationPlugin,
    PluginStatus,
    PluginTimeoutException,
    PluginInterruptedException,
)
from rico_validation_sdk.evidence import EvidenceArtifact


class FullLifecycleTestPlugin(SecurityValidationPlugin):
    def __init__(self, parameters=None, timeout_seconds=5):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)
        self.steps_executed = []

    def validate_parameters(self) -> bool:
        self.steps_executed.append("validate_parameters")
        if self.parameters.get("fail_params"):
            return False
        if self.parameters.get("raise_params"):
            raise ValueError("bad parameter format")
        return True

    def pre_check(self) -> bool:
        self.steps_executed.append("pre_check")
        return not bool(self.parameters.get("fail_precheck"))

    def execute(self) -> str:
        self.steps_executed.append("execute")
        if self.parameters.get("simulate_timeout"):
            time.sleep(2)
        if self.parameters.get("raise_execute"):
            raise RuntimeError("simulation crashed during execution")
        return PluginStatus.SUCCESS

    def gather_evidence(self) -> List[EvidenceArtifact]:
        self.steps_executed.append("gather_evidence")
        return [
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="test_output",
                sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                data={"output": "TEST_OK"},
            )
        ]

    def cleanup(self) -> bool:
        self.steps_executed.append("cleanup")
        return True


def test_full_lifecycle_happy_path():
    plugin = FullLifecycleTestPlugin(parameters={"timeout_seconds": 10})
    raw = plugin.run_safe("test-plugin-01")
    data = json.loads(raw)

    assert data["plugin_id"] == "test-plugin-01"
    assert data["status"] == PluginStatus.SUCCESS
    assert data["cleanup_success"] is True
    assert data["system_residue_detected"] is False
    assert len(data["evidence"]) == 1
    assert data["evidence"][0]["identifier"] == "test_output"
    assert plugin.steps_executed == ["validate_parameters", "pre_check", "execute", "gather_evidence", "cleanup"]


def test_parameter_validation_failure():
    plugin = FullLifecycleTestPlugin(parameters={"fail_params": True})
    raw = plugin.run_safe("test-plugin-param-fail")
    data = json.loads(raw)

    assert data["status"] == PluginStatus.PRECHECK_FAILED
    assert "parameter validation failed" in data["message"].lower()
    assert data["cleanup_success"] is True
    assert "cleanup" in plugin.steps_executed
    assert "execute" not in plugin.steps_executed


def test_parameter_validation_exception():
    plugin = FullLifecycleTestPlugin(parameters={"raise_params": True})
    raw = plugin.run_safe("test-plugin-param-err")
    data = json.loads(raw)

    assert data["status"] == PluginStatus.ERROR
    assert "bad parameter format" in data["message"]
    assert data["cleanup_success"] is True
    assert "cleanup" in plugin.steps_executed


def test_precheck_failure():
    plugin = FullLifecycleTestPlugin(parameters={"fail_precheck": True})
    raw = plugin.run_safe("test-plugin-precheck-fail")
    data = json.loads(raw)

    assert data["status"] == PluginStatus.PRECHECK_FAILED
    assert "preconditions not met" in data["message"].lower()
    assert data["cleanup_success"] is True
    assert plugin.steps_executed == ["validate_parameters", "pre_check", "cleanup"]


def test_execute_exception_guarantees_cleanup():
    plugin = FullLifecycleTestPlugin(parameters={"raise_execute": True})
    raw = plugin.run_safe("test-plugin-exec-crash")
    data = json.loads(raw)

    assert data["status"] == PluginStatus.ERROR
    assert "simulation crashed" in data["message"]
    assert data["cleanup_success"] is True
    assert "cleanup" in plugin.steps_executed


def test_timeout_enforcement():
    # Configure 1 second timeout and simulate 2 second delay
    plugin = FullLifecycleTestPlugin(parameters={"simulate_timeout": True, "timeout_seconds": 1})
    raw = plugin.run_safe("test-plugin-timeout")
    data = json.loads(raw)

    assert data["status"] == PluginStatus.TIMEOUT
    assert "exceeded timeout" in data["message"]
    assert data["cleanup_success"] is True
    assert "cleanup" in plugin.steps_executed
