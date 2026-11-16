# 🛡️ Rric00 Test Infrastructure & 4-Tier Validation Methodology

This document outlines the testing philosophy, 4-tier validation methodology, execution harnesses, and runner commands for the 100 new web backend plugins (`appsec_101` through `appsec_200`) on the **Rric00 Evidence-Driven Security Validation Platform**.

---

## 1. Testing Philosophy & Engineering Principles

In strict alignment with `GEMINI.md`, Rric00 evaluates enterprise security controls deterministically and empirically. The testing framework enforces the following mandatory principles:

1. **Engineering Honesty (Dürüstlük ve Bilimsel Yaklaşım):**
   - No mock facades or stubs that pass without executing real network and socket logic.
   - Probes must communicate with actual network targets, evaluate genuine HTTP/protocol responses, and produce forensic-grade evidence.
   - Flaws, unreachable hosts, and failed pre-checks must be reported with exact HTTP status codes and error taxonomy rather than masked as passes.

2. **Zero-Residue Policy (Sıfır Kalıntı İlkeleri):**
   - Every probe must strictly implement the 5-phase deterministic C lifecycle:
     `pre_check` -> `execute` -> `gather_evidence` -> `cleanup` -> `verify_zero_residue`
   - Bounded arenas and explicit buffer wiping (`explicit_bzero` / `memset_s`) are used for memory safety.
   - `cleanup_success` must be `true` and `system_residue_detected` must be `false` on every run.

3. **Fail-Closed Principle (Fail-Closed ve Guardrail Kuralı):**
   - Missing routes, throttling, or invalid formats must trigger explicit fail-closed verdicts before evaluating vulnerability decisions.
   - Any HTTP path with CRLF (`\r`, `\n`) or ASCII control characters (`c <= 0x20 || c >= 0x7f`) must be rejected with `RICO_PROBE_ERR_INVALID`.
   - Explicit branches are required for HTTP 404 (`ENDPOINT_NOT_FOUND_404`), HTTP 429 (`RATE_LIMITED_429`), and HTTP 422 (`INVALID_ID_FORMAT_REJECTED_422`).

4. **Pure C11 Standard & Zero External Runtime Dependencies:**
   - Probes are compiled in pure C (C11 standard) linked only against the Rric00 native C SDK (`plugins/sdk/c/include/rico_probe.h`).
   - Disallowed calls: `system()`, `popen()`, `execvp()`, `execl()`, `execv()`.

---

## 2. 4-Tier Test Architecture

The validation framework evaluates each probe across four sequential, isolated tiers:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Rric00 4-Tier Architecture                      │
├────────────────────────────────────────────────────────────────────────┤
│  Tier 1: Schema 3.0 Manifest Validation (plugin.yaml)                 │
│          • Validates against strict Schema Version 3.0                 │
│          • Zero hallucinated keys, mandatory blocks, MITRE mapping     │
├────────────────────────────────────────────────────────────────────────┤
│  Tier 2: Clean Standalone C11 Probe Compilation (probe.c)              │
│          • gcc -c -Wall -Wextra -Werror -pedantic -std=c11 -O2         │
│          • Pure C11, zero compiler warnings, zero missing symbols      │
├────────────────────────────────────────────────────────────────────────┤
│  Tier 3: Static & Behavioral Guardrails (probe.c & temporary .so)      │
│          • Static: rico_probe_resolve_http_path, fail-closed 404/429/422│
│          • Behavioral: intentional CRLF injection rejection             │
│          • Behavioral: active HTTP 404 fail-closed verdict verification│
├────────────────────────────────────────────────────────────────────────┤
│  Tier 4: Live Docker Lab Verification (ModSec, Kozalak, Control Plane) │
│          • Executes against live lab containers (ports 8081, 3455, 18080)│
│          • Verifies SHA-256 evidence digests and zero residue          │
└────────────────────────────────────────────────────────────────────────┘
```

### Tier 1: Schema 3.0 Manifest Validation
Validates `plugin.yaml` against the platform's strict Schema Version 3.0 specification via `skills/rric00-plugin-developer/scripts/validate_plugin_manifest.py`.
- **Mandatory Root Keys:** `schema_version`, `metadata`, `mitre_attack`, `requirements`, `safety_contract`, `parameters`, `cleanup`, `evidence_contract`, `execution`.
- **Mandatory Parameter Keys:** `target_host`, `target_port`, `target_path`, `api_prefix`.
- **Safety Contract:** `timeout_seconds`, `reversibility`, `impact_level`, `requires_network: true`.
- **Cleanup Block:** `mandatory: true`, `action_type: "command"`.
- **Evidence Contract:** `expected_keys`, `sha256_hashing: true`.
- **Execution Block:** `engine: "native_c_probe"`, `symbol: "g_probe_appsec_<num>_<name>"`, `source: "probe.c"`.

### Tier 2: Clean Standalone C11 Compilation
Verifies that each `probe.c` compiles standalone as an object file with strict C11 compliance flags:
```bash
gcc -c -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iplugins/sdk/c/include <probe.c> -o <probe.o>
```
Any compiler warning, implicit declaration, uninitialized variable, or non-portable construct fails Tier 2.

### Tier 3: Static & Behavioral Guardrails
Verifies code safety and protocol guardrails:
1. **Static Analysis:**
   - Inclusion of `"rico_probe.h"`.
   - Call to `rico_probe_resolve_http_path(ctx->params_json, ...)` for dynamic route resolution.
   - Explicit fail-closed handling for:
     - `http_status == 404` -> `verdict = "ENDPOINT_NOT_FOUND_404"`
     - `http_status == 429` -> `verdict = "RATE_LIMITED_429"` (or `RATE_LIMIT_THROTTLED_429`)
     - `http_status == 422` -> `verdict = "INVALID_ID_FORMAT_REJECTED_422"`
   - Presence of all 5 C lifecycle functions (`pre_check`, `execute`, `gather_evidence`, `cleanup`, `verify_zero_residue`).
   - Absence of forbidden process execution APIs (`system`, `popen`, `exec*`).
   - Exported symbol matches `execution.symbol` in `plugin.yaml`.
2. **Behavioral Analysis (Dynamic Test):**
   - Probe is compiled into a sandboxed shared library (`.so`) and executed via `bin/probe_test_harness`.
   - **CRLF Injection:** `target_path` is passed with `\r\n` and control characters (`/api/test\r\nX-Injected: yes`). Probe must reject and fail closed.
   - **404 Fail-Closed:** Probe is directed against a non-existent route on a live container. Verdict must match `ENDPOINT_NOT_FOUND_404`.

### Tier 4: Live Docker Lab Verification
Executes the probe against live target containers in the local Docker lab (`deployments/docker`):
- **ModSecurity CRS WAF (`127.0.0.1:8081`):** Verifies WAF attack detection, blocking (`HTTP 403`), and bypass inspection.
- **Kozalak Backend (`127.0.0.1:3455`):** Verifies modern backend API endpoints, authentication flows, ORM interactions, and GraphQL handling.
- **Rric00 Control Plane (`127.0.0.1:18080`):** Verifies management, routing, and administrative security validation.

**Tier 4 Assertions:**
- Valid execution JSON produced.
- `cleanup_success == true`.
- `system_residue_detected == false`.
- Evidence array is populated with 64-character SHA-256 hexadecimal digests.

---

## 3. Test Harness Architecture

The testing suite consists of two core components:

### 1. Standalone C Test Harness (`tests/e2e/harness_runner.c`)
Compiled to `bin/probe_test_harness`:
- Accepts probe shared object (`.so`), symbol name (`g_probe_appsec_...`), and JSON parameters.
- Uses `dlopen`/`dlsym` to dynamically load the probe definition.
- Initializes `rico_probe_ctx_t` via `rico_probe_init_ctx`.
- Executes `rico_probe_execute_lifecycle` (the full 5-phase deterministic cycle).
- Formats structured validation output via `rico_probe_format_result_json`.
- Enforces `rico_probe_secure_cleanup` to wipe memory and verify zero residue.

### 2. Comprehensive Test Runner (`tests/e2e/test_appsec_100_plugins.py`)
- Houses the authoritative registry for all 100 plugins (`appsec_101`..`appsec_200`) mapped by number, ID, name, milestone, tactic, and technique.
- Supports execution via both **Pytest** and **Standalone CLI**.
- Implements **Progressive Testability**: during milestones M1-M6, tests for un-scaffolded plugins are cleanly skipped; once a plugin is created, its tests immediately execute across all 4 tiers.
- In **Strict Mode** (`--strict` or `STRICT_APPSEC_100=1`), missing plugins fail immediately (for milestone M7 full-suite verification).

---

## 4. Test Execution Commands

### Prerequisites
Ensure the Docker lab containers are running:
```bash
docker ps | grep -E "samurai-zoo-modsec|kozalak_backend|rico_lab_control_plane"
```
Endpoints:
- ModSecurity WAF: `http://127.0.0.1:8081`
- Kozalak Backend: `http://127.0.0.1:3455/health`
- Control Plane:   `http://127.0.0.1:18080/healthz`

### Running the Test Suite via Pytest

1. **Run Full Test Suite:**
   ```bash
   pytest tests/e2e/test_appsec_100_plugins.py -v
   ```

2. **Run Only Infrastructure & Reference Probe Smoke Tests:**
   ```bash
   pytest tests/e2e/test_appsec_100_plugins.py -k "TestInfrastructureBasics" -v
   ```

3. **Filter by Tier:**
   ```bash
   # Tier 1 only (Manifest Schema 3.0 validation)
   pytest tests/e2e/test_appsec_100_plugins.py -k "tier1" -v

   # Tier 2 only (C11 Standalone compilation)
   pytest tests/e2e/test_appsec_100_plugins.py -k "tier2" -v

   # Tier 3 only (Static & behavioral guardrails)
   pytest tests/e2e/test_appsec_100_plugins.py -k "tier3" -v

   # Tier 4 only (Live Docker lab execution)
   pytest tests/e2e/test_appsec_100_plugins.py -k "tier4" -v
   ```

4. **Filter by Milestone / Batch:**
   ```bash
   # Milestone 2 (Identity & Federation: appsec_101..120)
   pytest tests/e2e/test_appsec_100_plugins.py -k "appsec-101 or appsec-102 or appsec-120" -v

   # Milestone 3 (API & Messaging: appsec_121..140)
   pytest tests/e2e/test_appsec_100_plugins.py -k "appsec-121 or appsec-140" -v
   ```

5. **Run in Strict Mode (Fail on Missing Plugins):**
   ```bash
   STRICT_APPSEC_100=1 pytest tests/e2e/test_appsec_100_plugins.py -v
   ```

### Running the Standalone CLI Test Runner

The script can be invoked directly from the terminal without pytest:

1. **Quick Smoke Test on Reference Probe & Lab Connectivity:**
   ```bash
   python3 tests/e2e/test_appsec_100_plugins.py --sample-only
   ```

2. **Test Specific Milestone (e.g. M2):**
   ```bash
   python3 tests/e2e/test_appsec_100_plugins.py --milestone M2
   ```

3. **Test Specific Plugin Range:**
   ```bash
   python3 tests/e2e/test_appsec_100_plugins.py --plugins 101-120 --tier 1,2,3
   ```

4. **Run Specific Tiers Only:**
   ```bash
   python3 tests/e2e/test_appsec_100_plugins.py --tier 1,2
   ```

5. **Run Full Verification in Strict Mode:**
   ```bash
   python3 tests/e2e/test_appsec_100_plugins.py --strict
   ```

---

## 5. Verification Matrix & Exit Codes

| Exit Code | Meaning | Action Required |
|---|---|---|
| `0` | All executed tests passed cleanly across active tiers. | Ready for merge/advancement. |
| `1` | One or more probes failed manifest validation, compilation, guardrails, or live execution. | Check error log; inspect probe.c or plugin.yaml. |
| `2` | Test harness argument or CLI parameter error. | Verify command syntax. |

---

## 6. Continuous Integration & Make Integration

To run tests via the project `Makefile`:
```bash
# Run all test suites
make test

# Run C probe test harness compilation
make bin/probe_test_harness
```
