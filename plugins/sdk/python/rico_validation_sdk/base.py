import dataclasses
import json
import time
from typing import Any, Dict, List
from .evidence import EvidenceArtifact, ValidationResult


class SecurityValidationPlugin:
    """Base class for all Rric00 security validation plugins."""

    def __init__(self, parameters: Dict[str, Any] = None):
        self.parameters = parameters or {}
        self.evidence_list: List[EvidenceArtifact] = []

    def pre_check(self) -> bool:
        """Verify preconditions and environment requirements."""
        raise NotImplementedError

    def execute(self) -> str:
        """Execute atomic validation technique."""
        raise NotImplementedError

    def gather_evidence(self) -> List[EvidenceArtifact]:
        """Harvest forensic artifacts."""
        raise NotImplementedError

    def cleanup(self) -> bool:
        """Roll back all side effects (Idempotent zero-residue)."""
        raise NotImplementedError

    def run_safe(self, plugin_id: str) -> str:
        """Safely execute the plugin lifecycle and return uniform JSON."""
        start = time.time()
        status = "FAILED"
        msg = ""
        cleanup_ok = False
        evidence: List[EvidenceArtifact] = []

        try:
            if not self.pre_check():
                end = time.time()
                result = ValidationResult(
                    plugin_id=plugin_id,
                    status="PRECHECK_FAILED",
                    start_time=start,
                    end_time=end,
                    duration_ms=(end - start) * 1000.0,
                    evidence=[],
                    cleanup_success=True,
                    system_residue_detected=False,
                    message="Environment preconditions not met.",
                )
                return json.dumps(dataclasses.asdict(result), indent=2)

            status = self.execute()
            evidence = self.gather_evidence()
            self.evidence_list = evidence
        except Exception as ex:
            status = "ERROR"
            msg = str(ex)
        finally:
            try:
                cleanup_ok = self.cleanup()
            except Exception as ex:
                cleanup_ok = False
                msg += f" [Cleanup error: {ex}]"

        end = time.time()
        result = ValidationResult(
            plugin_id=plugin_id,
            status=status,
            start_time=start,
            end_time=end,
            duration_ms=(end - start) * 1000.0,
            evidence=evidence,
            cleanup_success=cleanup_ok,
            system_residue_detected=False,
            message=msg,
        )
        return json.dumps(dataclasses.asdict(result), indent=2)
