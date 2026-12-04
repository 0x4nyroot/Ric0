---
name: rric00-plugin-developer
description: "Autonomous Ric0 security validation plugin developer skill. Guides AI models and developers in authoring deterministic, zero-residue MITRE ATT&CK and domain-family native C11 validation plugins adhering to Schema Version 3.1 and C11 SDK v4 (rico_probe_v4.h) without mocks or stubs."
---

# Ric0 Plugin Developer

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Role:** Autonomous Validation Probe & SDK Engineer  
> **Binding Rules:** [`GEMINI.md`](../../GEMINI.md) (Engineering Honesty, Zero Residue, Fail-Closed HTTP Calibration, Zero Hallucinated APIs)

---

## 1. Mission & Prohibited Hallucinations

This skill guides AI agents and engineers in authoring deterministic, zero-residue MITRE ATT&CK and domain-family validation probes (`1,191` compiled pure C11 probes across `11` runner catalogs, plus Python SDK reference plugins).

### Strictly Prohibited Hallucinated APIs & Manifest Fields
- `self.register_file(...)` — Does **not** exist in `rico_validation_sdk`.
- `self.register_command(...)` — Does **not** exist in `rico_validation_sdk`.
- `telemetry_expectations` — Unsupported manifest key (rejected by Go YAML parser).
- `agent_hooks` / `execution_strategy` — Unsupported manifest keys.

---

## 2. Five-Phase Deterministic Lifecycle Contract

Every validation probe — whether authored in **Pure C11 (`plugins/sdk/c/include/rico_probe_v4.h`)** or the **Python Validation SDK (`rico_validation_sdk`)** — must implement all 5 lifecycle phases:

```text
  ┌─────────────────────┐
  │ 1. pre_check()      │ ---> OS, privilege, target parameter & prerequisite check
  └──────────┬──────────┘
             │ (pass)
  ┌──────────▼──────────┐
  │ 2. execute()        │ ---> Atomic validation check (no persistence / no exploit)
  └──────────┬──────────┘
             │
  ┌──────────▼──────────┐
  │ 3. gather_evidence()│ ---> Structured evidence + 64-char hex SHA-256 digests
  └──────────┬──────────┘
             │
  ┌──────────▼──────────┐
  │ 4. cleanup()        │ ---> Idempotent LIFO rollback (runs even on failure)
  └──────────┬──────────┘
             │
  ┌──────────▼──────────┐
  │ 5. verify_zero_     │ ---> Programmatic audit confirming 0 files/procs/sockets left
  │    residue()        │
  └─────────────────────┘
```

### 2.1 Native C11 SDK v4 Contract (`rico_probe_v4.h`)

- Link against `plugins/sdk/c/include/rico_probe_v4.h` with zero external runtime dependencies.
- Allocate only within the bounded `memory_arena_t`; never leak heap memory under ASan/UBSan or Valgrind.
- For HTTP/AppSec probes, strictly enforce [`GEMINI.md`](../../GEMINI.md) Section 7.3:
  - Resolve routes dynamically via `rico_probe_resolve_http_path` (`target_path` and `api_prefix`) and reject CR/LF or control characters.
  - Handle `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), and `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) explicitly before producing vulnerability verdicts.
- Register new probes in the corresponding `runner/src/probe_catalog_*.inc` and `control-plane/internal/manifest/`.

### 2.2 Python SDK Contract (`rico_validation_sdk`)

```python
from typing import Any
from rico_validation_sdk import (
    SecurityValidationPlugin,
    PluginStatus,
    EvidenceArtifact,
)

class MyValidationPlugin(SecurityValidationPlugin):
    """Validation plugin description and MITRE ATT&CK mapping."""

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)

    def validate_parameters(self) -> bool:
        """Optionally validate runtime parameter types and bounds."""
        return True

    def pre_check(self) -> bool:
        """Verify target prerequisites; return True to proceed."""
        ...

    def execute(self) -> str:
        """Execute atomic check; return PluginStatus.SUCCESS / FAILED / BLOCKED_BY_DEFENSE."""
        ...

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """Return forensic artifacts; each sha256 digest must be 64 hex chars."""
        ...

    def cleanup(self) -> bool:
        """Idempotently roll back all ephemeral changes; return True on success."""
        ...

    def verify_zero_residue(self) -> bool:
        """Verify zero leftover files, sockets, or child processes."""
        ...
```

---

## 3. Two-Layer LIFO Cleanup & Zero-Residue Guarantees

### Layer 1: In-Situ LIFO Rollback Hooks (Python SDK)

Register rollback hooks immediately upon creating any ephemeral artifact:

```python
self.cleanup_coordinator.register_hook(
    os.remove, temp_file_path, name=f"remove_temp_file_{temp_file_path}"
)
```

`CleanupCoordinator` executes registered hooks in **LIFO (Last-In, First-Out)** order, ensuring nested files are removed before parent temporary directories.

### Layer 2: OS-Level C11 Ephemeral Runner HAL Cleanup

Even on abrupt signals (`SIGINT`/`SIGTERM`), the C11 runner terminates child process groups, runs `cleanup`, wipes sensitive memory (`explicit_bzero` / `SecureZeroMemory`), and executes declared manifest `cleanup.cleanup_commands` where applicable:

```yaml
cleanup:
  mandatory: true
  action_type: "command"
  description: "Remove ephemeral canary file and restore default posture"
  cleanup_commands:
    - "rm -f /tmp/rric00_canary_*.tmp"
```

---

## 4. Verification Gates

Before merging any new or modified probe:

1. **Manifest Validation:** `./bin/rico plugin validate <path/to/plugin.yaml>` and `skills/rric00-plugin-developer/scripts/validate_plugin_manifest.py`.
2. **Double-Cycle Idempotency:** Execute the probe twice consecutively and confirm `cleanup_success == True` and `system_residue_detected == False` on both cycles.
3. **C11 Memory Safety & Static Analysis:** Verify zero warnings/leaks under `make -C runner test_asan_strict`, `cppcheck`, and `clang-tidy`.
