# Ric0 Native C11 Validation Probes (`plugins/`)

This directory contains the security validation probes and SDKs for the **Ric0 Evidence-Driven Security Validation Platform**.

In strict conformance with [`GEMINI.md`](../GEMINI.md), validation probes are implemented in **Pure C11** with **zero external runtime dependencies** and operate under strict **bounded memory** and **zero-residue** guarantees.

---

## 1. Core Engineering Principles

1. **Pure Native C11 (Zero Target Runtime Dependencies):**
   - Probes compile to static/PIC native C11 and interface directly with OS syscalls or POSIX/Win32 APIs.
   - Target hosts never require Python, JVM, .NET, or non-standard shared libraries.
2. **In-Situ Execution & Bounded Memory:**
   - Probes execute inside the ephemeral runner's bounded memory arena (`memory_arena_t`).
   - Buffers are strictly bounded:
     - Maximum Evidence Artifacts: `8` (`RICO_PROBE_MAX_EVIDENCE`)
     - Maximum Data Payload: `4096` bytes (`RICO_PROBE_MAX_DATA_LEN`)
     - SHA-256 Digest: `64` hex characters
3. **Deterministic 5-Phase Lifecycle Contract:**
   $$\text{pre\_check} \longrightarrow \text{execute} \longrightarrow \text{gather\_evidence} \longrightarrow \text{cleanup} \longrightarrow \text{verify\_zero\_residue}$$
4. **Fail-Closed HTTP Calibration (`GEMINI.md` Section 7.3):**
   - HTTP/API probes resolve paths dynamically via `rico_probe_resolve_http_path` (`target_path` / `api_prefix`) and reject CR/LF and control characters.
   - `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), and `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) are handled explicitly before security-failure verdicts.
5. **Strict Zero-Residue Policy:**
   - Any ephemeral descriptors, buffers, or canaries must be cleaned up idempotently in `cleanup` and audited in `verify_zero_residue`.

---

## 2. Probe Lifecycle Contract (`rico_probe.h` / `rico_probe_v4.h`)

All native probes link against the C11 Probe SDK in [`plugins/sdk/c/`](sdk/c):

```c
#include "rico_probe_v4.h"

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

## 3. Directory Taxonomy (`1,192` Manifests · `13` MITRE ATT&CK Tactics)

Probes are organized under `13` MITRE ATT&CK tactic directories (`1,192` `plugin.yaml` manifests total; `1,191` compiled pure C11 probes across `11` runner catalogs):

```text
plugins/
├── c2/                      # TA0011: Command and Control (43)
├── collection/              # TA0009: Collection (39)
├── credential_access/       # TA0006: Credential Access (212)
├── defense_evasion/         # TA0005: Defense Evasion (258)
├── discovery/               # TA0007: Discovery (162)
├── execution/               # TA0002: Execution (47)
├── exfiltration/            # TA0010: Exfiltration (20)
├── impact/                  # TA0040: Impact (64)
├── initial_access/          # TA0001: Initial Access (177)
├── lateral_movement/        # TA0008: Lateral Movement (37)
├── persistence/             # TA0003: Persistence (50)
├── privilege_escalation/    # TA0004: Privilege Escalation (80)
├── reconnaissance/          # TA0043: Reconnaissance (3)
└── sdk/
    ├── c/                   # Native C11 Probe SDK (rico_probe.h / rico_probe_v4.h)
    └── python/              # Python Validation SDK (rico_validation_sdk)
```

---

## 4. Compiled C11 Domain Suites (`1,191` Probes)

Beyond the `471` core & Batch 6 OS/Host/Network MITRE ATT&CK probes, Ric0 compiles `720` domain-specialized pure C11 probes directly into `bin/rico-runner`:

- **AppSec & Web/API (`appsec_001..400`, `400` probes):** WAF/proxy desync & canonicalization, JWT/OAuth2/OIDC/SAML/WebAuthn auth controls, BOLA/IDOR/BFLA, rate-limiting, framework debug disclosures, Cloud IMDS SSRF, GraphQL, gRPC, SQLi/NoSQLi/SSTI/XXE canaries, and AI/LLM gateway controls.
- **Web Business Logic (`weblogic_001..060`, `60` probes):** Multi-step workflow state machines, race conditions, coupon/payment logic, and tenant boundary checks.
- **Active Directory (`ad_001..055`, `55` probes):** Kerberos, LDAP, ADCS, GPO, delegation, and cross-forest trust boundary audits.
- **Cloud (`cloud_001..045`, `45` probes):** AWS/GCP/Azure IMDSv2, IAM policy boundaries, storage exposure, and metadata controls.
- **Kubernetes (`k8s_001..040`, `40` probes):** API server auth, RBAC, Pod Security Admission, ServiceAccount tokens, and hostPath isolation.
- **Network (`net_001..035`, `35` probes):** Egress filtering, segmentation, DNS/TLS boundary validation.
- **Protocol (`proto_001..030`, `30` probes):** SMTP, SSH, Redis, SMB, HTTP/2, and TLS protocol security checks.
- **Client-Side (`client_001..030`, `30` probes):** CSP, CORS, Cookie flags, WebSocket origin validation, and browser security headers.
- **CI/CD (`cicd_001..025`, `25` probes):** Pipeline runner isolation, artifact signing, and secret hygiene checks.

See [docs/architecture/plugin_coverage_matrix.md](../docs/architecture/plugin_coverage_matrix.md) for the complete catalog breakdown and live query commands.
