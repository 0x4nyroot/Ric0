import dataclasses
import json
import signal
import time
from typing import Any
from .cleanup import CleanupCoordinator, register_rollback
from .evidence import EvidenceArtifact, ValidationResult
from .telemetry import SystemTelemetryCollector


class PluginStatus:
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PRECHECK_FAILED = "PRECHECK_FAILED"
    BLOCKED_BY_DEFENSE = "BLOCKED_BY_DEFENSE"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"


class PluginTimeoutException(Exception):
    """Raised when plugin execution exceeds the allowed timeout limit."""
    pass


class PluginInterruptedException(Exception):
    """Raised when plugin receives SIGINT or SIGTERM."""
    pass


class SecurityValidationPlugin:
    """
    Base class for all Rric00 security validation plugins.
    Enforces a strict lifecycle contract:
    validate_parameters -> pre_check -> execute -> gather_evidence -> cleanup.
    Guarantees idempotent cleanup execution even under exceptions, timeouts, or signals.
    """

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        self.parameters: dict[str, Any] = parameters or {}
        # Allow timeout_seconds override from parameters dictionary
        param_timeout = self.parameters.get("timeout_seconds")
        if param_timeout is not None:
            try:
                self.timeout_seconds = int(param_timeout)
            except (ValueError, TypeError):
                self.timeout_seconds = timeout_seconds
        else:
            self.timeout_seconds = int(timeout_seconds)

        self.evidence_list: list[EvidenceArtifact] = []
        self._cleanup_called: bool = False
        self._interrupted: bool = False
        self.cleanup_commands: list[str] = list(self.parameters.get("cleanup_commands", []))
        self.cleanup_coordinator: CleanupCoordinator = CleanupCoordinator(auto_atexit=False)
        self._residue_verified: bool = True

    def validate_parameters(self) -> bool:
        """
        Validate input parameters against plugin requirements.
        Subclasses can override to perform domain-specific schema checks.
        """
        return True

    def pre_check(self) -> bool:
        """Verify preconditions, OS compatibility, and environment requirements."""
        raise NotImplementedError

    def execute(self) -> str:
        """Execute atomic validation technique and return a PluginStatus string."""
        raise NotImplementedError

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """Harvest forensic artifacts and hashes produced by the execution."""
        raise NotImplementedError

    def cleanup(self) -> bool:
        """
        Roll back all side effects, remove temp files, and kill child processes.
        Must be strictly idempotent and guarantee zero residual footprint.
        """
        raise NotImplementedError

    def verify_zero_residue(self) -> bool:
        """
        Verify that the target system is in a pristine zero-residue state
        after cleanup. Subclasses can override to inspect files, sockets,
        or registry entries. Returns True if zero residual footprint is confirmed.
        """
        return True

    def _safe_cleanup(self) -> bool:
        """Internal wrapper to safely invoke cleanup and coordinator rollback hooks."""
        self._cleanup_called = True
        clean_ok = True
        try:
            clean_ok = bool(self.cleanup())
        except Exception:
            clean_ok = False

        try:
            _, errors = self.cleanup_coordinator.execute_all(ignore_errors=True)
            if errors:
                clean_ok = False
        except Exception:
            clean_ok = False

        try:
            residue_clean = self.verify_zero_residue()
            if not residue_clean:
                self._residue_verified = False
        except Exception:
            self._residue_verified = False

        return clean_ok

    def run_safe(self, plugin_id: str) -> str:
        """
        Safely execute the complete plugin lifecycle and return uniform JSON.
        Guarantees cleanup is executed under all exit scenarios.
        """
        start = time.time()
        status = PluginStatus.FAILED
        msg = ""
        cleanup_ok = False
        evidence: list[EvidenceArtifact] = []

        # 1. Parameter Validation
        try:
            if not self.validate_parameters():
                cleanup_ok = self._safe_cleanup()
                end = time.time()
                result = ValidationResult(
                    plugin_id=plugin_id,
                    status=PluginStatus.PRECHECK_FAILED,
                    start_time=start,
                    end_time=end,
                    duration_ms=(end - start) * 1000.0,
                    evidence=[],
                    cleanup_success=cleanup_ok,
                    system_residue_detected=False,
                    message="Input parameter validation failed.",
                )
                return json.dumps(dataclasses.asdict(result), indent=2)
        except Exception as ex:
            cleanup_ok = self._safe_cleanup()
            end = time.time()
            result = ValidationResult(
                plugin_id=plugin_id,
                status=PluginStatus.ERROR,
                start_time=start,
                end_time=end,
                duration_ms=(end - start) * 1000.0,
                evidence=[],
                cleanup_success=cleanup_ok,
                system_residue_detected=False,
                message=f"Parameter validation error: {ex}",
            )
            return json.dumps(dataclasses.asdict(result), indent=2)

        # 2. Setup Signal and Alarm Interceptors
        orig_sigterm = None
        orig_sigint = None
        orig_sigalrm = None
        alarm_set = False

        def _signal_handler(signum, frame):
            self._interrupted = True
            raise PluginInterruptedException(f"Plugin interrupted by signal {signum}")

        def _alarm_handler(signum, frame):
            raise PluginTimeoutException(f"Plugin exceeded timeout of {self.timeout_seconds}s")

        try:
            # Only install signal handlers in the main thread
            if hasattr(signal, "SIGTERM"):
                orig_sigterm = signal.signal(signal.SIGTERM, _signal_handler)
            if hasattr(signal, "SIGINT"):
                orig_sigint = signal.signal(signal.SIGINT, _signal_handler)
            if hasattr(signal, "SIGALRM") and self.timeout_seconds > 0:
                orig_sigalrm = signal.signal(signal.SIGALRM, _alarm_handler)
                signal.alarm(self.timeout_seconds)
                alarm_set = True
        except (ValueError, AttributeError):
            # Running in a worker thread where signal.signal is not allowed
            pass

        # 3. Telemetry and Lifecycle Execution Loop
        telemetry_collector = SystemTelemetryCollector()
        telemetry_collector.start()
        telemetry: dict[str, Any] = {}
        degradation_report: dict[str, Any] | None = None

        try:
            if not self.pre_check():
                status = PluginStatus.PRECHECK_FAILED
                msg = "Environment preconditions not met."
            else:
                status = self.execute()
                evidence = self.gather_evidence()
                self.evidence_list = evidence

        except PluginTimeoutException as ex:
            status = PluginStatus.TIMEOUT
            msg = str(ex)
        except PluginInterruptedException as ex:
            status = PluginStatus.ERROR
            msg = str(ex)
        except Exception as ex:
            status = PluginStatus.ERROR
            msg = str(ex)
        finally:
            # Cancel alarm if active
            if alarm_set:
                try:
                    signal.alarm(0)
                except Exception:
                    pass

            # Restore original signal handlers
            try:
                if orig_sigterm is not None:
                    signal.signal(signal.SIGTERM, orig_sigterm)
                if orig_sigint is not None:
                    signal.signal(signal.SIGINT, orig_sigint)
                if orig_sigalrm is not None:
                    signal.signal(signal.SIGALRM, orig_sigalrm)
            except (ValueError, AttributeError):
                pass

            # Mandatory Idempotent Cleanup
            try:
                cleanup_ok = self._safe_cleanup()
            except Exception as ex:
                cleanup_ok = False
                msg += f" [Cleanup error: {ex}]"

            # Capture telemetry and degradation metrics
            try:
                telemetry, degradation_report = telemetry_collector.stop()
            except Exception:
                telemetry = {}
                degradation_report = None

        end = time.time()
        residue_detected = bool(
            (degradation_report and degradation_report.get("operational_degradation_detected"))
            or not self._residue_verified
        )
        result = ValidationResult(
            plugin_id=plugin_id,
            status=status,
            start_time=start,
            end_time=end,
            duration_ms=(end - start) * 1000.0,
            evidence=evidence,
            cleanup_success=cleanup_ok,
            system_residue_detected=residue_detected,
            message=msg,
            telemetry=telemetry,
            degradation_report=degradation_report,
        )
        return json.dumps(dataclasses.asdict(result), indent=2)

