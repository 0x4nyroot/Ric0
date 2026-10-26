import json
from unittest.mock import MagicMock
import pytest

from rico_validation_sdk import (
    CleanupCoordinator,
    EvidenceArtifact,
    PluginStatus,
    RollbackHook,
    SecurityValidationPlugin,
    register_rollback,
)


def test_rollback_hook_execution_and_idempotence():
    call_count = 0

    def mock_cleanup_action(val: int):
        nonlocal call_count
        call_count += val

    hook = RollbackHook(mock_cleanup_action, 5, name="test_action")
    assert not hook.executed
    assert not hook.success

    assert hook.execute() is True
    assert hook.executed
    assert hook.success
    assert call_count == 5

    # Second execution must be idempotent and not re-call target
    assert hook.execute() is True
    assert call_count == 5


def test_rollback_hook_error_isolation():
    def broken_action():
        raise ValueError("Simulated rollback failure")

    hook = RollbackHook(broken_action, name="broken_action")
    assert hook.execute() is False
    assert hook.executed
    assert not hook.success
    assert isinstance(hook.error, ValueError)


def test_cleanup_coordinator_lifo_order():
    execution_order = []

    coordinator = CleanupCoordinator(auto_atexit=False)
    coordinator.register_hook(lambda: execution_order.append("A"), name="A")
    coordinator.register_hook(lambda: execution_order.append("B"), name="B")
    coordinator.register_hook(lambda: execution_order.append("C"), name="C")

    count, errors = coordinator.execute_all()
    assert count == 3
    assert not errors
    assert execution_order == ["C", "B", "A"], "Rollback hooks must execute in LIFO order"


def test_cleanup_coordinator_error_isolation():
    execution_record = []

    def failing_hook():
        execution_record.append("FAIL")
        raise RuntimeError("Hook crash")

    coordinator = CleanupCoordinator(auto_atexit=False)
    coordinator.register_hook(lambda: execution_record.append("FIRST"), name="first")
    coordinator.register_hook(failing_hook, name="failing")
    coordinator.register_hook(lambda: execution_record.append("LAST"), name="last")

    count, errors = coordinator.execute_all(ignore_errors=True)
    assert count == 3
    assert len(errors) == 1
    assert "Hook crash" in str(errors[0])
    assert execution_record == ["LAST", "FAIL", "FIRST"]


def test_cleanup_coordinator_idempotency():
    call_count = 0

    def increment():
        nonlocal call_count
        call_count += 1

    coordinator = CleanupCoordinator(auto_atexit=False)
    coordinator.register_hook(increment)

    c1, e1 = coordinator.execute_all()
    assert c1 == 1
    assert not e1
    assert call_count == 1

    # Second call should not re-execute
    c2, e2 = coordinator.execute_all()
    assert c2 == 0
    assert not e2
    assert call_count == 1


def test_cleanup_coordinator_unregister():
    mock_fn = MagicMock()
    coordinator = CleanupCoordinator(auto_atexit=False)
    hook = coordinator.register_hook(mock_fn)

    assert coordinator.unregister_hook(hook) is True
    assert coordinator.unregister_hook(hook) is False

    count, _ = coordinator.execute_all()
    assert count == 0
    mock_fn.assert_not_called()


class RollbackTestingPlugin(SecurityValidationPlugin):
    def __init__(self, parameters=None):
        super().__init__(parameters)
        self.canary_state = "initial"
        self.residue_flag = True

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        self.canary_state = "modified"
        # Register in-situ rollback hook
        self.cleanup_coordinator.register_hook(self._rollback_canary, name="canary_rollback")

        if self.parameters.get("raise_error"):
            raise RuntimeError("Execution crashed unexpectedly")

        return PluginStatus.SUCCESS

    def _rollback_canary(self):
        self.canary_state = "rolled_back"

    def gather_evidence(self) -> list[EvidenceArtifact]:
        return []

    def cleanup(self) -> bool:
        return True

    def verify_zero_residue(self) -> bool:
        return self.residue_flag


def test_plugin_cleanup_coordinator_happy_path():
    plugin = RollbackTestingPlugin()
    out = plugin.run_safe("test-plugin")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert plugin.canary_state == "rolled_back"


def test_plugin_cleanup_coordinator_on_execution_crash():
    plugin = RollbackTestingPlugin(parameters={"raise_error": True})
    out = plugin.run_safe("test-plugin-crash")
    res = json.loads(out)

    assert res["status"] == PluginStatus.ERROR
    assert "Execution crashed unexpectedly" in res["message"]
    assert res["cleanup_success"] is True
    # Verify rollback hook was executed despite crash
    assert plugin.canary_state == "rolled_back"


def test_plugin_verify_zero_residue_detected():
    plugin = RollbackTestingPlugin()
    plugin.residue_flag = False  # Simulate residue remaining

    out = plugin.run_safe("test-plugin-residue")
    res = json.loads(out)

    assert res["system_residue_detected"] is True


def test_plugin_cleanup_commands_parsed():
    cmds = ["systemctl stop test.service", "rm -f /run/test.service"]
    plugin = RollbackTestingPlugin(parameters={"cleanup_commands": cmds})
    assert plugin.cleanup_commands == cmds
