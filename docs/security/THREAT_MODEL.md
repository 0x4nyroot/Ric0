# Rric00 (Rico) — Threat Model & Security Boundaries

> **Authorized Use Only:** Rric00 is an Evidence-Driven Security Validation Platform built strictly for testing defensive controls on systems where explicit written authorization exists. Unauthorized testing against third-party systems is prohibited.

---

## 1. Security Design Invariants

Rric00 enforces five non-negotiable architectural invariants (binding under [`GEMINI.md`](../../GEMINI.md)):

1. **Fail-Closed Scope Enforcement:** Any missing, unsigned, malformed, expired, revoked, or out-of-scope target request terminates immediately with `SCOPE_VIOLATION`. Ambiguity never falls through to execution.
2. **Dual-Stage Authorization Verification:** Scope boundaries are validated both in the Go Control Plane *before dispatch* and independently inside the C11 Ephemeral Runner *before probe execution* (Ed25519 signature verification + clock-drift window `±60 s` + local NIC IP binding + in-memory CRL check).
3. **Zero-Residue Ephemeral Execution:** The runner never installs persistence mechanisms (no services, cron jobs, registry run keys, rootkits, or kernel hooks). On completion or unexpected `SIGINT`/`SIGTERM`, child process groups are terminated and sensitive memory is explicitly zeroed (`explicit_bzero` / `SecureZeroMemory`).
4. **Tamper-Evident Evidence Integrity:** All artifacts are SHA-256 hashed, Ed25519 attested, and chained in an append-only WORM audit ledger with offline RFC 6962 Merkle verification.
5. **Mandatory Database Port Isolation (`5099`):** PostgreSQL is strictly restricted to Port `5099`; connections to default Port `5432` are rejected programmatically to prevent accidental collision with host databases.

---

## 2. Trust Boundaries

| Boundary | Components Separated | Controls Enforced |
| :--- | :--- | :--- |
| **B1: Operator / AI Agent → Control Plane** | CLI / MCP Clients ↔ Go Control Plane | Scope allowlists, JSON-RPC schema validation, parameter sanitization (CRLF / control-char rejection), RBAC/workspace isolation |
| **B2: Control Plane → Regional Slave** | Master ↔ Regional Slave (`:9443`) | Mutual TLS (mTLS) gRPC with cluster root CA PKI |
| **B3: Control Plane ↔ Ephemeral Runner** | Go Orchestrator ↔ C11 Runner (`:8443` / `wss://`) | Wire Protocol v3 (X25519 + Ed25519 + ChaCha20-Poly1305 AEAD, AAD header binding, RFC 6479 sliding-window anti-replay) |
| **B4: Ephemeral Runner → Target Host** | C11 Probe ↔ OS / Application Controls | Dual-stage Ed25519 scope check, local NIC IP match, bounded memory arena, 5-phase lifecycle (`cleanup` + `verify_zero_residue`), fail-closed HTTP `404`/`429`/`422` classification |
| **B5: Control Plane → Persistence** | Go Store ↔ PostgreSQL (`5099`) & S3 WORM | Mandatory Port `5099` guard, parameterized SQL, append-only SHA-256 hash chain, WORM object retention |

---

## 3. STRIDE Threat Analysis & Mitigations

| Threat Category | Concrete Threat Scenario | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Rogue runner connects to Control Plane, or forged task claims valid scope | Mutual Ed25519 identity verification during Wire v3 handshake; runner verifies Ed25519 Master public key over canonical scope JSON | `runner/tests/test_handshake.c`, `runner/tests/test_scope_security.c` |
| **Tampering** | SSL-inspection proxy or MITM modifies commands or evidence frames in transit; attacker edits historical DB logs | Inner ChaCha20-Poly1305 AEAD rejects single-bit tampering `100%` fail-closed even across TLS-bumping proxies; SHA-256 WORM hash chain + Merkle proofs detect ledger edits | `control-plane/internal/cluster/enterprise_egress_soak_test.go`, `control-plane/internal/evidence/ledger.go` |
| **Repudiation** | Operator or external agent disputes whether/when a probe ran | Every run, scope decision, artifact digest, and cleanup status is cryptographically linked in `audit_ledger` | `rico evidence verify-proof` |
| **Information Disclosure** | Sensitive keys/buffers linger in runner memory after exit; probe leaves temp files on host | Bounded arena wiped via `explicit_bzero` / `SecureZeroMemory` on normal exit and emergency signal handlers; `verify_zero_residue` audits cleanup | `runner/tests/test_valgrind_lifecycle.c`, `runner/tests/test_asan_comprehensive.c` |
| **Denial of Service** | High-rate probing saturates target subnet, or malformed binary frames crash runner | Per-subnet (`/24` / `/64`) token-bucket rate limiter with non-blocking cooldown; strict bounded frame parsing fuzz-tested (`>= 1M` iterations, `0` crashes) | `tests/fuzz/fuzz_protocol_frame.c`, `control-plane/internal/jobqueue/race_test.go` |
| **Elevation of Privilege** | Out-of-scope target execution, CRLF header injection via MCP/CLI params, or revoked token reuse | Fail-closed CIDR & port gatekeeper (`SCOPE_VIOLATION`), strict control-char rejection in `rico_probe_resolve_http_path`, immediate CRL killswitch (`rico scope revoke`) | `tests/security/test_scope_violation_matrix.go`, `runner/tests/test_scope_phase10.c` |

---

## 4. Non-Goals & Explicit Prohibitions

The following capabilities are **architecturally prohibited** in Rric00:

- Persistent C2 beacons, rootkits, syscall hooking, or hidden daemon installation.
- Destructive exploitation payloads, ransomware encryption of real user data, or unrecoverable state mutation.
- Credential exfiltration of live production secrets (credential-access probes inspect boundaries/configurations or use ephemeral synthetic canaries only).
- Silent error swallowing or reporting target service degradation as a validation "success."

---

## 5. Reporting Security Vulnerabilities

If you discover a security vulnerability in Rric00 itself (e.g., scope bypass, cryptographic flaw, memory corruption in the C11 runner, or command/parameter injection):

1. **Do not** open a public issue with exploit details.
2. Report privately via GitHub Security Advisories (Private Vulnerability Reporting) on the repository.
3. Include a minimal reproduction, affected component/commit, and impact assessment.
