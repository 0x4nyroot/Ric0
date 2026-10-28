"""
Rric00 Validation SDK - Two-Layer Cleanup Coordinator & Rollback Infrastructure.
Guarantees zero-residue rollback even under crashes, unhandled exceptions, and timeouts.
Layer 1: Python in-situ finally / atexit rollback hooks.
Layer 2: OS-level cleanup_commands executed as fallback by C Ephemeral Runner HAL.
"""

from __future__ import annotations

import atexit
import logging
import threading
from typing import Any
from collections.abc import Callable

logger = logging.getLogger("rico_validation_sdk.cleanup")


class RollbackHook:
    """Represents an atomic rollback operation with execution tracking."""

    def __init__(self, func: Callable[..., Any], *args: Any, name: str = "", **kwargs: Any):
        self.func = func
        self.args = args
        self.kwargs = kwargs
        self.name = name or getattr(func, "__name__", "anonymous_rollback_hook")
        self.executed: bool = False
        self.success: bool = False
        self.error: Exception | None = None

    def execute(self) -> bool:
        """Execute the rollback hook safely. Guarantees idempotent single execution."""
        if self.executed:
            return self.success

        self.executed = True
        try:
            self.func(*self.args, **self.kwargs)
            self.success = True
            self.error = None
            return True
        except Exception as ex:
            self.success = False
            self.error = ex
            logger.warning("Rollback hook '%s' failed: %s", self.name, ex)
            return False


class CleanupCoordinator:
    """
    Coordinates Layer 1 in-situ rollback operations.
    Maintains a LIFO (stack) of registered rollback hooks and executes them
    in reverse order of creation upon completion, failure, or process termination.
    """

    def __init__(self, auto_atexit: bool = False):
        self._hooks: list[RollbackHook] = []
        self._lock = threading.Lock()
        self._is_cleaning: bool = False
        self._cleanup_completed: bool = False
        if auto_atexit:
            atexit.register(self.execute_all)

    def register_hook(
        self, func: Callable[..., Any], *args: Any, name: str = "", **kwargs: Any
    ) -> RollbackHook:
        """Register a new rollback hook to be executed on cleanup."""
        hook = RollbackHook(func, *args, name=name, **kwargs)
        with self._lock:
            self._hooks.append(hook)
        return hook

    def unregister_hook(self, hook: RollbackHook) -> bool:
        """Unregister a rollback hook if it is no longer required."""
        with self._lock:
            if hook in self._hooks:
                self._hooks.remove(hook)
                return True
        return False

    def execute_all(self, ignore_errors: bool = True) -> tuple[int, list[Exception]]:
        """
        Execute all registered rollback hooks in LIFO order (reverse registration).
        Guarantees idempotency and error isolation.
        """
        with self._lock:
            if self._is_cleaning or self._cleanup_completed:
                return 0, []
            self._is_cleaning = True
            hooks_to_run = list(reversed(self._hooks))

        executed_count = 0
        errors: list[Exception] = []

        for hook in hooks_to_run:
            ok = hook.execute()
            executed_count += 1
            if not ok and hook.error is not None:
                errors.append(hook.error)
                if not ignore_errors:
                    break

        with self._lock:
            self._is_cleaning = False
            self._cleanup_completed = True

        return executed_count, errors

    @property
    def has_pending_hooks(self) -> bool:
        """Check if there are any unexecuted rollback hooks."""
        with self._lock:
            return any(not h.executed for h in self._hooks)

    @property
    def all_hooks_succeeded(self) -> bool:
        """Check if all executed hooks completed successfully."""
        with self._lock:
            if not self._hooks:
                return True
            return all(h.executed and h.success for h in self._hooks)

    def clear(self) -> None:
        """Reset all registered hooks and state."""
        with self._lock:
            self._hooks.clear()
            self._is_cleaning = False
            self._cleanup_completed = False


# Module-level default coordinator for quick registration
_DEFAULT_COORDINATOR = CleanupCoordinator(auto_atexit=True)


def register_rollback(
    func: Callable[..., Any], *args: Any, name: str = "", **kwargs: Any
) -> RollbackHook:
    """Convenience function to register a hook with the default global coordinator."""
    return _DEFAULT_COORDINATOR.register_hook(func, *args, name=name, **kwargs)


def get_default_coordinator() -> CleanupCoordinator:
    """Return the default module-level cleanup coordinator."""
    return _DEFAULT_COORDINATOR
