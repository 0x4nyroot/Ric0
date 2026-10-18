# 🧩 Rric00 Validation SDK (`rico_validation_sdk`)

Standard Python execution library for Rric00 atomic security validation plugins.

## Principles

1. **Zero External Dependencies:** Built strictly using the Python 3.10+ standard library.
2. **Guaranteed Idempotent Cleanup:** Enforces `cleanup()` execution under all conditions (success, failure, exceptions, timeouts, SIGINT/SIGTERM signals).
3. **Forensic Evidence Fidelity:** Structured artifacts with cryptographic SHA-256 digests aligned with PostgreSQL 5099 WORM audit ledger schemas.
4. **Transparent Degradation Reporting (GEMINI.md Rule 4):** Measures CPU and memory deltas to report operational disruption as degradation rather than false success.
5. **Restricted Sandbox Execution:** Enforces fail-closed network policies and Linux `PR_SET_NO_NEW_PRIVS`.

## Plugin Lifecycle Contract

Every validation plugin subclasses `SecurityValidationPlugin` and implements:

```python
from rico_validation_sdk import (
    SecurityValidationPlugin,
    PluginStatus,
    EvidenceArtifact,
    EvidenceCollector,
)

class MyAtomicProbe(SecurityValidationPlugin):
    def validate_parameters(self) -> bool:
        return True

    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        # Perform atomic probe
        return PluginStatus.SUCCESS

    def gather_evidence(self):
        collector = EvidenceCollector()
        collector.add_stdout_artifact("probe_output", "Captured output")
        return collector.get_artifacts()

    def cleanup(self) -> bool:
        # Mandatory zero-residual cleanup
        return True
```
