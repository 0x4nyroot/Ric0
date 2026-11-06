# 🛡️ Rric00 Native C Validation Probes (Plugins)

This directory contains the security validation probes for the **Rric00 Evidence-Driven Security Validation Platform**.

In strict conformance with [`GEMINI.md`](../GEMINI.md), all validation probes are implemented as **Pure C** components with **zero external runtime dependencies** (eliminating target host Python runtime dependencies) and operate under strict **bounded memory** and **zero-residue** guarantees.

---

## 1. Core Engineering Principles

1. **Pure Native C (Zero Python Dependency):**
   - Probes must compile to static/PIC native C and interface directly with OS syscalls or POSIX/Win32 APIs.
   - Target hosts must never require Python, external interpreters, or non-standard dynamic shared libraries.
2. **In-Situ Execution & Bounded Memory:**
   - Probes execute in memory using the ephemeral runner's bounded memory arena (`memory_arena_t`).
   - All buffers are strictly bounded:
     - Maximum Evidence Artifacts: `8` (`RICO_PROBE_MAX_EVIDENCE`)
     - Maximum Data Payload: `4096` bytes (`RICO_PROBE_MAX_DATA_LEN`)
     - SHA-256 Checksum: `64` hex characters
3. **Deterministic Lifecycle Contract:**
   - Every probe must implement the complete lifecycle:
     $$\text{pre\_check} \longrightarrow \text{execute} \longrightarrow \text{gather\_evidence} \longrightarrow \text{cleanup} \longrightarrow \text{verify\_zero\_residue}$$
4. **Strict Zero-Residue Policy:**
   - If temporary file descriptors, memory buffers, or processes are allocated, `cleanup` must reset them to baseline.
   - `verify_zero_residue` must programmatically audit and verify that no residual artifacts remain on the system.

---

## 2. Probe Lifecycle Contract (`rico_probe.h`)

All probes link against the C Probe SDK in [`plugins/sdk/c/`](sdk/c):

```c
#include "rico_probe.h"

static int probe_example_pre_check(rico_probe_ctx_t *ctx);
static int probe_example_execute(rico_probe_ctx_t *ctx);
static int probe_example_gather_evidence(rico_probe_ctx_t *ctx);
static int probe_example_cleanup(rico_probe_ctx_t *ctx);
static int probe_example_verify_zero_residue(rico_probe_ctx_t *ctx);

const rico_probe_def_t probe_example = {
    .plugin_id = "plugin-mitre-tXXXX-example",
    .name = "Enterprise Security Control Validation Probe",
    .technique_id = "TXXXX",
    .tactic = "TA000X - Tactic Name",
    .pre_check = probe_example_pre_check,
    .execute = probe_example_execute,
    .gather_evidence = probe_example_gather_evidence,
    .cleanup = probe_example_cleanup,
    .verify_zero_residue = probe_example_verify_zero_residue,
};
```

---

## 3. Directory Taxonomy (12 MITRE Tactics)

Probes are organized under the 12 MITRE ATT&CK enterprise tactics:

```
plugins/
├── c2/                      # TA0011: Command and Control
├── collection/              # TA0009: Collection
├── credential_access/       # TA0006: Credential Access
├── defense_evasion/         # TA0005: Defense Evasion
├── discovery/               # TA0007: Discovery
├── execution/               # TA0002: Execution
├── exfiltration/            # TA0010: Exfiltration
├── impact/                  # TA0040: Impact
├── initial_access/          # TA0001: Initial Access
├── lateral_movement/        # TA0008: Lateral Movement
├── persistence/             # TA0003: Persistence
├── privilege_escalation/    # TA0004: Privilege Escalation
└── sdk/
    └── c/                   # Native C Probe SDK (rico_probe.h & libricoprobe.a)
```
