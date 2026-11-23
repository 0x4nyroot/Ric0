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
    ├── c/                   # Native C Probe SDK (rico_probe.h & libricoprobe.a)
    └── python/              # Python Validation SDK (rico_validation_sdk)
```

---

## 4. Web, Backend & Application Security Suite (400 Native C Probes)

In addition to **375 OS, Host, Cloud, and Network MITRE ATT&CK techniques**, Rric00 integrates a dedicated suite of **400 pure C in-memory validation probes** (`appsec_001..400`) targeting modern web applications, reverse proxies, microservices, AI/LLM gateways, vector databases, and APIs (775 plugin directories total under `plugins/`):

1. **Domain 1: WAF & Reverse Proxy Verification (Probes 001 - 025)**
   - HTTP Request Smuggling & Desynchronization (CL.TE, TE.CL, TE.TE)
   - WAF Normalization & Canonicalization (Double URL-encoding, overlong UTF-8, matrix path semicolons, backslashes)
   - Host Header Injection, Port Confusion & Cache Poisoning (X-Forwarded-Host, unkeyed protocols, cache deception)
   - WAF Rule Evasion Canaries (SQLi comment/hex interleaving, XSS SVG/body events, CMDi $IFS/pipe, SSTI Jinja2, SSRF decimal/octal, XXE entity expansion)

2. **Domain 2: Modern API & Authentication Security (Probes 026 - 050)**
   - JWT Security Validation (alg:none, RS256/HS256 algorithm confusion, expired tokens, future nbf, empty secret, kid path traversal, untrusted jku, signature stripping)
   - BOLA / IDOR Authorization Matrix (cross-tenant role boundaries, profile parameter enumeration, sequential vs UUID entropy, BFLA method tampering, vertical privilege escalation, mass assignment role injection, HTTP parameter pollution)
   - Login & Credential Stuffing Rate-Limiting (10-burst login throttling, 6-digit OTP rate limiting, password reset flooding, X-Forwarded-For bypass resistance, authentication timing enumeration)
   - API Key & OAuth2 Security (URL query key leakage audit, empty bearer handling, open redirect uri validation, state parameter enforcement, PKCE challenge requirements)

3. **Domain 3: Backend Service & Configuration Disclosure (Probes 051 - 075)**
   - Framework & Debug Endpoints (Spring Boot Actuator env/heapdump/beans, Django Debug Toolbar/admin, Symfony Profiler, Rails console, Laravel Telescope, Swagger UI/OpenAPI, ASP.NET trace, phpinfo, Prometheus metrics)
   - Cloud Instance Metadata SSRF Canaries (AWS IMDSv1 vs IMDSv2 token enforcement, GCP Metadata-Flavor header verification, Azure IMDS metadata header check, Kubernetes ServiceAccount token exposure)
   - Source Control & Infrastructure Leakage (HEAD requests for /.git/HEAD, /.git/config, /.env, /docker-compose.yml, /web.config, /backup.sql, /backup.zip, /.github/workflows/ci.yml)

4. **Domain 4: GraphQL, gRPC & Advanced Application Security (Probes 076 - 100)**
   - GraphQL Security Probes (Schema introspection exposure, typo field suggestions, 10-layer circular query depth DoS limit, 50-alias query batching DoS limit, interactive GraphiQL console exposure, GET mutation CSRF, Relay Node global ID IDOR)
   - gRPC Protocol Audits (Server reflection service exposure, cleartext HTTP/2 h2c prior knowledge audit, authorization metadata token requirement, client deadline/timeout enforcement, max frame size DoS limits)
   - Browser & Session Security Audits (CORS wildcard with credentials, reflected arbitrary Origin, null Origin acceptance, Content Security Policy enforcement, unsafe-eval/inline checks, frame-ancestors clickjacking defense, Cookie HttpOnly/Secure/SameSite flags, nosniff MIME protection, HSTS preload, JSON prototype pollution, and open redirect validation)

All probes are compiled directly into the static Musl-libc runner binary, execute in bounded memory arenas with zero heap leaks (validated under Valgrind & ASan), and strictly enforce the zero-residue contract.
