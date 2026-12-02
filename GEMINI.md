# Ric0 — Project Principles & Engineering Standards

This document establishes binding engineering, architectural, metric-honesty, and safety rules for **Ric0 — Evidence-Driven Security Validation Platform**.

---

## 1. Engineering Honesty & Scientific Rigor

1. **No exaggeration, hype, or unsubstantiated "production-grade" / "undetectable" claims:**
   - No component may be labeled **"production-grade"** unless verified end-to-end across real enterprise infrastructure (multi-OS, Active Directory, cross-forest, egress filtering, modern EDR/XDR), passed static and dynamic analysis in CI/CD (ASan/UBSan, Valgrind, static analyzers), and validated under full protocol and load tests.
   - Current stage: **Refactor / Production-Readiness Architecture Transformation Stage**.
2. **No Offensive / Marketing Jargon:**
   - Claims such as "FUD (Fully Undetectable)", "Unbreakable C2", or "Zero-Day Exploit Machine" are strictly prohibited.
   - Ric0 is **not** an offensive botnet or C2 malware framework; it is an **Evidence-Driven Security Validation Platform** that empirically validates defensive controls.

---

## 2. Metric, Mathematical & Timing Consistency

1. **Exact Metric Calculations:**
   - Validation success rates, scope violation rates, telemetry latency, and drop rates must always be computed accurately against total dispatched volume.
   - Example: If 25 out of 1,000 triggered probes fail, the failure rate is **2.5%** — metrics may never be manipulated.
2. **Time and Rate Consistency ($T = N / \text{Rate}$):**
   - Mathematical consistency between duration ($T$), operation count ($N$), and throughput ($\text{OPS}$ / $\text{PPS}$) must hold. Claims violating hardware or network bounds are forbidden.
3. **Transparent Metric Definitions:**
   - Internal software counters must be separated from OS / NIC hardware counters.
   - Internal queue wait latency must be reported separately from end-to-end network or database RTT.
4. **Never Report Operational Degradation as Success:**
   - If a test causes excessive target CPU/memory exhaustion, service unresponsiveness, or latency spikes, it must be reported explicitly as **"measurable operational disruption / degradation"** (`degradation_report`), never as a validation success.

---

## 3. Product Identity & Primary KPIs

1. **Platform Positioning:**
   - Ric0 is not an exploit kit or covert C2 botnet.
   - Ric0 deterministically evaluates how effectively enterprise security controls (EDR, SIEM, WAF, DLP, IAM, Kubernetes, segmentation) respond to adversary techniques using atomic, evidence-producing, zero-residue probes.
2. **Primary KPIs:**
   - Not "how many hosts were compromised", but **$\max \text{Evidence Fidelity}$** (forensic/cryptographic certainty) and **$\min \text{System Residue}$** (zero leftover artifacts and zero operational risk).

---

## 4. Infrastructure & Database Rules

1. **Mandatory Database Port `5099`:**
   - PostgreSQL must **never** use default port `5432`; it must strictly use **Port `5099`**.
   - All Docker files, `.env` configs, Go `database/sql` / `pgx` connection builders, CLI commands, and tests must enforce Port `5099`.
2. **State & Evidence Separation:**
   - Control Plane state (FSM, job queue, audit ledger) is stored in PostgreSQL (Port `5099`) with ACID guarantees.
   - Evidence artifacts (logs, telemetry, structured outputs) are SHA-256 hashed, digitally signed (Ed25519), and persisted in WORM storage.

---

## 5. Ephemeral Runner Principles

1. **Zero External Dependencies:**
   - The Ephemeral Runner (`runner/`) is written in pure C11 and must require no external Python, JVM, .NET, or non-standard shared library runtimes on target hosts. Static `musl-libc` builds are preferred where supported.
2. **In-Memory / In-Situ Execution:**
   - The runner never installs persistent services, cron jobs, registry run keys, or background daemons on target systems.
   - It executes signed tasks transiently, gathers evidence, and exits immediately upon completion.
3. **Strict Zero-Residue Policy:**
   - On normal completion or unexpected `SIGINT`/`SIGTERM`, all sensitive memory buffers must be wiped with `explicit_bzero` / `SecureZeroMemory`, temporary descriptors closed, and child process groups terminated cleanly.
   - Persistence, rootkits, or kernel/syscall hooking mechanisms are prohibited.

---

## 6. Security & Fail-Closed Scope Validation Engine

1. **Fail-Closed Principle:**
   - Before any task executes, target IP, CIDR, hostname, port, and execution time window must be verified against a cryptographically signed authorization in the Control Plane Scope Engine and re-verified by the Runner.
   - Not a single unsigned, revoked, expired, or out-of-scope test may execute; the system must halt immediately with an explicit `SCOPE_VIOLATION` error.
2. **Cryptographic Transport Security:**
   - All Runner ↔ Control Plane traffic uses Wire Protocol v3 with mutual X25519 + Ed25519 authentication and ChaCha20-Poly1305 AEAD encryption.
   - Every frame enforces monotonic sequence IDs, sliding-window anti-replay protection (RFC 6479), and authenticated AAD integrity checks.

---

## 7. Plugin Contract & Calibration Rules

1. **Declarative Manifest + Native Execution:**
   - **YAML Manifest (`plugin.yaml`, Schema v3.x):** Declaratively defines plugin ID, description, MITRE ATT&CK ID, privilege tier, timeout, parameters, mandatory cleanup metadata, and evidence schema.
   - **Native C11 Execution (`rico_probe_v4.h`) / Python SDK (`rico_validation_sdk`):** Executes atomic probes inside bounded memory arenas and produces structured JSON evidence.
2. **Idempotence & Mandatory Cleanup:**
   - Every plugin must implement idempotent `cleanup` and `verify_zero_residue` hooks that run even when execution fails.
3. **Section 7.3 — HTTP / AppSec Probe Calibration & Fail-Closed Validation Rule:**
   - **No Hardcoded Route Prefixes (`target_path` & `api_prefix`):** HTTP/API probes must never hardcode immutable versioned routes such as `/api/v1/...`. Every HTTP/AppSec probe must support runtime `target_path` (direct route override) and `api_prefix` (prefix rewriting) via `plugin.yaml` and `rico_probe_resolve_http_path`, rejecting CR/LF and control characters.
   - **Mandatory Fail-Closed `HTTP 404 / 429 / 422` Handling (`ENDPOINT_NOT_FOUND_404`, `RATE_LIMITED_429`):** No probe expecting a control block (`400`, `401`, `403`, `405`) or rate limit may fall through an `else` branch directly to `VULNERABLE` / `ALLOWED` / `*_ACCEPTED` / `SECURITY_HEADER_STRIPPED_OR_CRASH`:
     - `http_status == 404` must be classified as `ENDPOINT_NOT_FOUND_404` *before* security-failure branches and separated from WAF blocks (`403`/`406`).
     - In non-rate-limit endpoint/JWT/API/OAuth/GraphQL/gRPC probes, `http_status == 429` must be reported fail-closed as `RATE_LIMITED_429` rather than falling into an `else -> VULNERABLE` branch.
     - In IDOR/BOLA and HPP probes, schema/UUID validation rejections returning `http_status == 422` must be classified as safe rejections (`INVALID_ID_FORMAT_REJECTED_422` / `HPP_SANITIZED_400`), never as `IDOR_EXPOSURE_DETECTED`.
   - **Lossless MCP & Control Plane Parameter Forwarding:** `rico_execute_probe`, `rico_campaign_run`, and runner invocations must forward `target_port`, `target_path`, `api_prefix`, and `parameters` losslessly to the C11 probe.

---

## 8. Modularity & Code Quality

1. **Clear Directory Boundaries:**
   - Keep strict separation across `control-plane/`, `runner/`, `plugins/`, `playbooks/`, `api/`, `deployments/`, `docs/`, `skills/`, and `tests/`.
   - Enforce Single Responsibility; avoid monolithic multi-thousand-line files.
2. **Testing & Verification Standards:**
   - Maintain unit tests (Go, C, Python), integration tests, and Valgrind/ASan/UBSan memory-safety gates.
   - Weakening tests, artificially widening tolerances, or skipping failing checks to pass CI is strictly prohibited.
