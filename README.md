<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img src="assets/logo-dark.svg" alt="Ric0" width="240" />
  </picture>
</p>

<h1 align="center">Ric0 — Evidence-Driven Security Validation Platform</h1>

<p align="center">
  Deterministic, zero-residue, cryptographically attested validation of enterprise security controls<br/>
  (EDR · SIEM · WAF · DLP · IAM · Active Directory · Cloud · Kubernetes · APIs)
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="control-plane/go.mod"><img src="https://img.shields.io/badge/Control%20Plane-Go%201.23+-00ADD8.svg" alt="Go 1.23+" /></a>
  <a href="runner/"><img src="https://img.shields.io/badge/Ephemeral%20Runner-Pure%20C11-555555.svg" alt="Pure C11 Runner" /></a>
  <a href="docs/architecture/plugin_coverage_matrix.md"><img src="https://img.shields.io/badge/C11%20Probes-1%2C191%20Compiled-2ea44f.svg" alt="1,191 Compiled Probes" /></a>
  <a href="docs/architecture/native_go_mcp_server.md"><img src="https://img.shields.io/badge/Native%20MCP-52%20Tools%20%C2%B7%2010%20Resources%20%C2%B7%208%20Prompts-6f42c1.svg" alt="Native Go MCP Server" /></a>
  <a href="GEMINI.md"><img src="https://img.shields.io/badge/PostgreSQL-Port%205099%20Enforced-336791.svg" alt="PostgreSQL Port 5099" /></a>
</p>

---

> **Current Engineering Stage:** Refactor / Production-Readiness Architecture Transformation (per [`GEMINI.md`](GEMINI.md))  
> **Documentation Hub:** [docs/README.md](docs/README.md) · [Usage Guide](docs/USAGE_GUIDE.md) · [Architecture](docs/architecture/ARCHITECTURE.md) · [Threat Model](docs/security/THREAT_MODEL.md) · [Security Policy](SECURITY.md)

---

## Table of Contents

- [1. What Is Ric0 (and What It Is Not)](#1-what-is-ric0-and-what-it-is-not)
- [2. End-to-End Architecture & Deployment Topology](#2-end-to-end-architecture--deployment-topology)
- [3. Execution Lifecycle & Wire Protocol v3](#3-execution-lifecycle--wire-protocol-v3)
- [4. Security Invariants & Fail-Closed Guardrails](#4-security-invariants--fail-closed-guardrails)
- [5. Compiled Pure C11 Probe & Playbook Ecosystem](#5-compiled-pure-c11-probe--playbook-ecosystem)
- [6. Native Go MCP Server & AI Agent Integration](#6-native-go-mcp-server--ai-agent-integration)
- [7. Empirical Verification & Measured Benchmarks](#7-empirical-verification--measured-benchmarks)
- [8. Quickstart & Common Workflows](#8-quickstart--common-workflows)
- [9. Repository Layout](#9-repository-layout)
- [10. Documentation, Contributing & Legal Notice](#10-documentation-contributing--legal-notice)

---

## 1. What Is Ric0 (and What It Is Not)

**Ric0** (`rico` CLI) is an **Evidence-Driven Security Validation Platform** built for purple teams, detection engineers, and AppSec/platform security teams who need **empirical proof** that defensive controls work under real adversary techniques — without introducing operational risk or leaving artifacts behind.

| Dimension | Traditional C2 / Exploit Kits | Ric0 Security Validation Platform |
| :--- | :--- | :--- |
| **Primary Goal** | Covert persistent access / exploitation | $\max \text{Evidence Fidelity}$ and $\min \text{System Residue}$ |
| **Target Footprint** | Services, cron jobs, registry keys, implants | Ephemeral pure C11 execution in bounded RAM arenas; zero persistence |
| **Authorization** | None / operator discretion | Dual-stage fail-closed Ed25519 Scope Engine + local NIC binding + CRL killswitch |
| **Credential Safety** | LSASS/SAM/NTDS dumps written to disk | `0-byte` dump policy; read-only handle/DACL checks or single synthetic canary + `explicit_bzero` |
| **Auditability** | Unstructured console logs | SHA-256 hash-chained WORM Audit Ledger + Ed25519 attestation + offline RFC 6962 Merkle proofs |
| **AI Automation** | Ad-hoc shell generation | Native Go MCP Server (`52` tools, `10` resources, `8` prompts) + `8` guardrail skills |

---

## 2. End-to-End Architecture & Deployment Topology

Ric0 separates **orchestration**, **cryptographic scope enforcement**, **ephemeral target execution**, **immutable storage**, and **AI-agent reasoning** into distinct trust boundaries.

### 2.1. Multi-Zone Master / Slave / Runner Topology

```mermaid
flowchart TB
    subgraph Operators ["Trust Zone 0 — Operators & AI Agents"]
        CLI["rico Unified CLI"]
        AI["AI Agents\n(Claude Code · Gemini CLI · Antigravity · Cursor)"]
    end

    subgraph Central ["Trust Zone 1 — Central Master Control Plane (Go 1.23+)"]
        API["REST API (:8080) & gRPC mTLS (:9443)"]
        MCP["Native Go MCP Server\n52 Tools · 10 Resources · 8 Prompts"]
        Scope["Fail-Closed Scope Gatekeeper\nEd25519 Intent Signer · CIDR · CRL"]
        FSM["Deterministic 10-State FSM\n& 50-Playbook DAG Engine"]
        Queue["Non-Blocking Priority JobQueue\nPer-Subnet (/24, /64) Token-Bucket Limiter"]
        OAST["Scoped OAST Listeners\n(HTTP · DNS · SMTP)"]
        Detect["Closed-Loop Detection Correlator\n(Wazuh · Falcon · Defender · Splunk)"]
        Ledger["WORM Audit Ledger\nSHA-256 Chain · RFC 6962 Merkle Proofs"]
    end

    subgraph Storage ["Trust Zone 2 — Persistence & Forensic Vault"]
        PG[("PostgreSQL 16\nMandatory Port 5099\nACID State & Audit Ledger")]
        WORM[("S3 / MinIO WORM Vault\nImmutable Evidence Blobs")]
    end

    subgraph Edge ["Trust Zone 3 — Regional / DMZ Segment"]
        Slave["Regional Slave Control Plane\n(mTLS gRPC :9443 -> Master)"]
        Proxy["Enterprise Egress / SSL-Inspection Proxy\n(HTTP CONNECT · TLS-Bump · DPI)"]
        Sidecar["Optional Runtime DOM Sidecar\n(Headless Chrome CDP)"]
    end

    subgraph Targets ["Trust Zone 4 — Authorized Target Hosts"]
        Runner["Pure C11 Ephemeral Runner (rico-runner)\nBounded Memory Arena · Zero External Deps\nLinux HAL (prctl/explicit_bzero) · Win32 HAL (Job Objects/SecureZeroMemory)"]
        Probes["1,191 Compiled C11 Probes\n(11 Domain Catalogs · 5-Phase Lifecycle)"]
        Controls["Defensive Controls Under Test\n(EDR · SIEM · WAF · IAM · AD · K8s · APIs)"]
    end

    CLI --> API
    AI <-- "JSON-RPC 2.0\n(stdio / HTTP SSE)" --> MCP
    API --> Scope
    MCP --> Scope
    Scope --> FSM --> Queue
    FSM --> Ledger
    FSM --> Detect
    FSM --> OAST
    MCP --> Sidecar
    Ledger <--> PG
    Ledger <--> WORM

    Queue <-- "mTLS gRPC (:9443)" --> Slave
    Slave <-- "Wire Protocol v3\nDirect TCP (:8443) or WSS over Proxy\n(X25519 + Ed25519 + ChaCha20-Poly1305 AEAD)" --> Proxy
    Proxy <--> Runner
    Runner --> Probes --> Controls
    Probes -- "Signed Evidence + Cleanup Proof" --> Runner

    classDef purpleNode fill:#3b0764,stroke:#a855f7,stroke-width:2px,color:#f5f3ff
    classDef cyanNode fill:#0c4a6e,stroke:#38bdf8,stroke-width:2px,color:#f0f9ff
    classDef guardNode fill:#4c1d95,stroke:#c084fc,stroke-width:2.5px,color:#faf5ff
    classDef emeraldNode fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#ecfdf5
    classDef amberNode fill:#451a03,stroke:#f59e0b,stroke-width:2px,color:#fffbeb
    classDef runnerNode fill:#1e293b,stroke:#38bdf8,stroke-width:2.5px,color:#f8fafc
    classDef targetNode fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#eef2ff

    class CLI,AI purpleNode
    class API,MCP,FSM,Queue,OAST,Detect,Ledger cyanNode
    class Scope guardNode
    class PG,WORM emeraldNode
    class Slave,Proxy,Sidecar amberNode
    class Runner,Probes runnerNode
    class Controls targetNode

    style Operators fill:#1e1033,stroke:#9333ea,stroke-width:2px,color:#e9d5ff
    style Central fill:#082032,stroke:#0ea5e9,stroke-width:2px,color:#bae6fd
    style Storage fill:#042f2e,stroke:#10b981,stroke-width:2px,color:#a7f3d0
    style Edge fill:#291808,stroke:#d97706,stroke-width:2px,color:#fde68a
    style Targets fill:#111827,stroke:#6366f1,stroke-width:2px,color:#c7d2fe
```

### 2.2. Layer Responsibilities

| Layer | Directory / Binary | Technology | Core Responsibilities |
| :--- | :--- | :--- | :--- |
| **Control Plane** | `control-plane/` (`rico-server`, `rico`) | Go `1.23+` | Deterministic validation FSM, non-blocking priority job queue with min-heap cooldown (no subnet Head-of-Line blocking), per-subnet rate limiting, fail-closed scope gatekeeper, Master/Slave mTLS gRPC clustering, REST API, closed-loop EDR/SIEM correlation, scoped OAST callbacks. |
| **MCP Gateway** | `control-plane/cmd/rico-mcp` (`rico-mcp`) | Go `1.23+` | Native Model Context Protocol (`2024-11-05`) server over `stdio` or streamable HTTP/SSE exposing `52` tools, `10` resources, and `8` prompts with multi-tenant RBAC auth. |
| **Ephemeral Runner** | `runner/` (`rico-runner`, `rico_runner.exe`) | Pure C11 (`musl`/GCC/MinGW) | Zero external runtime dependencies (no Python/JVM/.NET/OpenSSL required on target hosts), bounded bump-pointer arena (`memory_arena_t`), cross-platform Linux & Windows HAL, dual-stage Ed25519 + NIC + CRL verification, immediate memory wiping on exit or `SIGINT`/`SIGTERM`. |
| **Probe & Playbook Library** | `plugins/`, `playbooks/` | Pure C11 SDK v4 + YAML v3.1 | `1,192` declarative manifests (`1,191` compiled pure C11 probes across `11` runner catalogs and `13` MITRE ATT&CK tactic directories) + `50` multi-stage DAG validation playbooks. |
| **Storage & WORM Ledger** | `deployments/migrations/`, `internal/evidence/` | PostgreSQL (`5099`) + S3/MinIO | Strict Port `5099` relational store for FSM state & metadata; append-only SHA-256 hash-chained `audit_ledger`; Ed25519 attestation; offline RFC 6962 Merkle dossiers; immutable S3 WORM object vault. |
| **Runtime DOM Sidecar** | `services/dom-sidecar/` | Node / Chrome CDP | Optional same-origin script bundle scanner and runtime DOM security auditor invoked via `rico_dom_audit`. |

---

## 3. Execution Lifecycle & Wire Protocol v3

### 3.1. Deterministic Control Plane FSM & 5-Phase Probe Contract

No validation run can transition to `COMPLETED` until post-execution cleanup and zero-residue verification have been attested:

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator / MCP Agent
    participant CP as Control Plane (Go FSM)
    participant DB as PostgreSQL (Port 5099)
    participant Run as Ephemeral Runner (Pure C11)
    participant Def as Target Controls (EDR/WAF/IAM)

    Op->>CP: Dispatch probe / campaign / DAG playbook
    CP->>CP: Stage 1 Scope Check (CIDR, Port, Window, CRL)
    Note over CP: Reject immediately with SCOPE_VIOLATION if invalid
    CP->>DB: Record PENDING -> SCOPE_VALIDATING -> QUEUED
    CP->>Run: Wire v3 AEAD Frame (Signed Ed25519 Scope Token + Task)
    Run->>Run: Stage 2 Verification (Ed25519 sig, ±60s drift, local NIC IP, CRL)
    Run->>Run: Phase 1: pre_check()
    Run->>Def: Phase 2: execute() (atomic, bounded, calibrated)
    Def-->>Run: Control verdict (BLOCKED / DETECTED / EXPOSED / 404 / 429 / 422)
    Run->>Run: Phase 3: gather_evidence() (SHA-256 digests in bounded arena)
    Run->>Run: Phase 4: cleanup() (idempotent LIFO rollback)
    Run->>Run: Phase 5: verify_zero_residue() + explicit_bzero()
    Run-->>CP: Encrypted Evidence Envelope + Cleanup Attestation
    CP->>DB: Persist Artifact + Append WORM Audit Ledger Block (SHA-256 + Merkle)
    CP-->>Op: Structured Verdict + Cryptographic Dossier Reference
```

### 3.2. Wire Protocol v3 Transport Security

- **Mutual Cryptographic Handshake:** Ephemeral **X25519** Diffie-Hellman key exchange authenticated by **Ed25519** identity keys.
- **Authenticated Binary Framing:** **RFC 8439 ChaCha20-Poly1305 AEAD** with 32-byte binary header bound as Additional Authenticated Data (AAD).
- **Anti-Replay Protection:** Strict monotonic sequence tracking with **RFC 6479** sliding-window replay rejection.
- **Enterprise Proxy Traversal:** Supports direct TCP (`:8443`) and **RFC 6455 WebSocket (`wss://`)** encapsulation through authenticated HTTP CONNECT and TLS-bumping SSL-inspection proxies — inner AEAD rejects single-bit MITM tampering `100%` fail-closed.

---

## 4. Security Invariants & Fail-Closed Guardrails

All components are governed by [`GEMINI.md`](GEMINI.md) and [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md):

1. **Dual-Stage Fail-Closed Scope:** Both the Go Control Plane and the C11 Runner independently verify Ed25519 signatures, IP pinning (DNS rebinding resistance), clock drift (`±60 s`), local NIC interface match (`getifaddrs` / `GetAdaptersAddresses`), and CRL revocations (`rico scope revoke`).
2. **Mandatory PostgreSQL Port `5099`:** Default port `5432` is programmatically prohibited across connection builders, Docker files, CLI flags, and MCP tools to prevent collisions with host databases.
3. **Zero-Residue Memory & Process Hygiene:** Bounded bump-pointer memory arenas (`memory_arena_t`), child process-group teardown (`prctl` / Win32 Job Objects with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), and explicit memory zeroing (`explicit_bzero` / `SecureZeroMemory`).
4. **Fail-Closed HTTP / AppSec Calibration (`GEMINI.md` Section 7.3):**
   - Zero hardcoded versioned paths; every HTTP/AppSec probe resolves routes dynamically via `target_path` and `api_prefix` (`rico_probe_resolve_http_path`) while rejecting CR/LF and control characters.
   - `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), and `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) are classified fail-closed before security-failure verdicts to prevent false positives.
5. **Dual Safety Tiers:** Probes default to `safe_readonly`; probes performing reversible canary actions (`controlled_canary_rollback`) require explicit `allow_controlled_mutation: true` inside the signed Ed25519 scope token.

---

## 5. Compiled Pure C11 Probe & Playbook Ecosystem

Ric0 ships **`1,192` plugin manifests** across `13` MITRE ATT&CK tactic directories, **`1,191` compiled pure C11 probes** linked directly into `bin/rico-runner` across `11` catalogs, and **`50` declarative YAML DAG playbooks** (`playbooks/playbook_001..050_*.yaml`):

| Domain Catalog (`runner/src/probe_catalog*`) | Focus Area | Compiled Probes |
| :--- | :--- | :---: |
| **Core MITRE ATT&CK** (`probe_catalog_all.c`) | Linux, Windows HAL, macOS, AD/Kerberos, Cloud, Container, Network | `374` |
| **Batch 6 MITRE Expansion** (`probe_catalog_batch6.inc`) | Extended Enterprise ATT&CK sub-techniques | `97` |
| **AppSec & API Suite** (`probe_catalog_appsec.inc`) | WAF/proxy desync, JWT/OAuth2/OIDC/SAML/WebAuthn, BOLA/IDOR, GraphQL, gRPC, SSRF, SQLi/NoSQLi/SSTI/XXE, AI/LLM Gateways | `400` |
| **Web Business Logic** (`probe_catalog_weblogic.inc`) | Multi-step workflows, race conditions, state-machine & payment guardrails | `60` |
| **Active Directory** (`probe_catalog_ad.inc`) | Kerberos, LDAP, ADCS, GPO, delegation & cross-forest trust boundaries | `55` |
| **Cloud Infrastructure** (`probe_catalog_cloud.inc`) | AWS/GCP/Azure IMDSv2, IAM, storage policies & metadata controls | `45` |
| **Kubernetes** (`probe_catalog_k8s.inc`) | API server auth, RBAC, Pod Security Admission, ServiceAccount & hostPath isolation | `40` |
| **Network Segmentation** (`probe_catalog_net.inc`) | Egress filtering, DNS/TLS perimeter & lateral movement boundaries | `35` |
| **Protocol Security** (`probe_catalog_proto.inc`) | SMTP, SSH, Redis, SMB, HTTP/2 & TLS controls | `30` |
| **Client-Side Security** (`probe_catalog_client.inc`) | CSP, CORS, Cookie flags, WebSocket origins & browser headers | `30` |
| **CI/CD Pipelines** (`probe_catalog_cicd.inc`) | Runner isolation, artifact signing & secret hygiene | `25` |
| **Total** | **11 Unified Pure C11 Catalogs + 50 DAG Playbooks** | **`1,191`** |

See [docs/architecture/plugin_coverage_matrix.md](docs/architecture/plugin_coverage_matrix.md) for the tactic-by-tactic distribution (`1,192` manifests across `13` tactic folders).

---

## 6. Native Go MCP Server & AI Agent Integration

`bin/rico-mcp` implements **Model Context Protocol (MCP) `2024-11-05`** natively in Go (`stdio` or streamable HTTP/SSE) so external LLM agents can plan, execute, correlate, and audit security validations while Ric0 enforces every cryptographic scope and safety boundary:

- **`52` Native MCP Tools:** Workspace & target governance (`13`), plugin catalog & DAG playbooks (`8`), execution/campaigns/workflows/DOM audit (`12`), WORM evidence & Merkle ledger (`6`), closed-loop SIEM/EDR correlation & OAST listeners (`8`), and cluster/runner/DB diagnostics (`5`).
- **`10` MCP Resources:** `rico://rules/gemini`, `rico://plugins/catalog`, `rico://scope/active`, `rico://playbooks`, `rico://ledger/latest`, `rico://detection/providers`, `rico://oast/interactions/{run_id}`, and skill manuals.
- **`8` MCP Prompts:** `security_posture_validation`, `author_c_probe`, `recommend_probes`, `correlate_siem_detection`, `playbook_dag_orchestration`, `campaign_regression_audit`, `appsec_openapi_validation`, `author_dag_playbook`.
- **`8` AI Guardrail Skills (`skills/`):** Multi-engine policy manuals (`skills/skills.yaml`) for Antigravity, Gemini CLI, Claude Code, and Cursor.

### Connect an AI Client (after `make all`)

**Claude Code / Claude Desktop (`.mcp.json` or `claude_desktop_config.json`):**
```json
{
  "mcpServers": {
    "rico": {
      "command": "/path/to/Ric0/bin/rico-mcp",
      "args": []
    }
  }
}
```

**Google Antigravity / Gemini CLI (`agy`):**
```bash
agy mcp add rico -- /path/to/Ric0/bin/rico-mcp
```

See [docs/architecture/native_go_mcp_server.md](docs/architecture/native_go_mcp_server.md) for the complete 52-tool reference.

---

## 7. Empirical Verification & Measured Benchmarks

All figures below come directly from executable test harnesses in this repository (see [Empirical Verification Report](docs/benchmarks/VERIFICATION_REPORT.md) and [Port 5099 Load Benchmark](docs/benchmarks/LOAD_SCALE_BENCHMARK.md) for hardware specs, methodology, and reproduction commands):

| Verification Gate | Measured Empirical Result | Harness / Command |
| :--- | :--- | :--- |
| **Fail-Closed Scope Enforcement** | `0.00%` bypass (`0 / 100` out-of-scope attempts) | `tests/security/test_scope_violation_matrix.go` |
| **C11 Runner Memory Leaks** | `0 bytes` (`definitely lost: 0`, `indirectly lost: 0`) | Valgrind + `make -C runner test_asan_strict` |
| **Wire Protocol v3 Fuzzing** | `0` crashes across `>= 1,000,000` iterations | `tests/fuzz/fuzz_protocol_frame.c` (libFuzzer) |
| **Runner Startup & Footprint** | `P95: 0.488 ms` startup · `2.6 MB` baseline / `5.8 MB` peak RSS (`4 MB` arena) | `runner/tests/benchmark_startup.c`, `benchmark_memory.c` |
| **Control Plane JobQueue (`-race`)** | `47,511.64 jobs/s` (`500` concurrent producers, `2,500` jobs, `0` races/leaks) | `control-plane/internal/jobqueue` |
| **Live PostgreSQL 16.15 (Port `5099`, `fsync=on`)** | `2,271.2 runs/s` row/artifact burst · `1,760.9 blocks/s` WORM ledger · `862.31 runs/s` full FSM (`rico-loadbench`, `0` leaks) | `control-plane/internal/store/db_load_integration_test.go` |
| **Enterprise SSL-Inspection Proxy & Multi-Master Soak** | `96 / 96` runs (`75.75 runs/s`, `P95: 12–17 ms`), `278.9–279.4 ms` Primary→Secondary failover, `100%` MITM AEAD rejection | `control-plane/internal/cluster/enterprise_egress_soak_test.go` |

> [!NOTE]
> **Engineering Transparency ([`GEMINI.md`](GEMINI.md) Rule 1):** Multi-OS Windows HAL, Active Directory/Kerberos, and XDR correlation matrices have been verified end-to-end against live RFC 4120 KDC / RFC 4511 LDAPv3 listeners, Win32 shims, and SIEM/XDR protocol emulators. External field verification on physical Windows Server AD forests and live commercial EDR tenants is still required before declaring full enterprise production certification.

---

## 8. Quickstart & Common Workflows

### Prerequisites

- **Go:** `1.23+`
- **C Toolchain:** `gcc` or `clang`, `make` (optional: `musl-tools` for static runner builds, `cppcheck`, `clang-tidy`, `valgrind`)
- **Python:** `3.10+` (`pytest` for SDK/skill test suites)
- **Docker:** Docker Engine + Compose v2 (optional; not required for `--dev` in-memory mode)

### 1. Build All Binaries

```bash
git clone https://github.com/0x4nyroot/Ric0.git
cd Ric0
make all
```

Produces `bin/rico`, `bin/rico-server`, `bin/rico-runner`, and `bin/rico-mcp`.

### 2. Run Locally (Zero-DB Dev Mode or Full PostgreSQL Port `5099`)

```bash
# Option A: Quick Zero-DB in-memory Control Plane
./bin/rico server start --dev

# Option B: Full mode backed by PostgreSQL 16 strictly on Port 5099
./bin/rico db up
./bin/rico db migrate
./bin/rico server start
```

### 3. Authorize a Scope & Execute Probes

```bash
# Authorize a target CIDR (fail-closed scope)
./bin/rico scope create \
  --name "Local Staging Audit" \
  --cidr "127.0.0.1/32,192.0.2.0/24" \
  --window-hours 24 \
  --org "Security Engineering"

# Run runner self-test and inspect all 1,191 compiled C11 probes
./bin/rico-runner --self-test
./bin/rico-runner --catalog

# Execute an atomic MITRE ATT&CK probe
./bin/rico test run --plugin t1082 --json

# Execute a calibrated AppSec probe against a local API endpoint
./bin/rico-runner \
  --probe plugin-appsec-041-api_login_rate_limit \
  --params '{"target_host":"127.0.0.1","target_port":8080,"target_path":"/api/v1/auth/login"}'

# Verify WORM forensic evidence and export an offline Merkle audit dossier
./bin/rico evidence list
./bin/rico evidence export <RUN_ID> --out audit_dossier.json
./bin/rico evidence verify-proof audit_dossier.json
```

### 4. Run Test Suites & Docker Verification Lab

```bash
# Unified Go, C11, and Python test suites
make test

# Strict C11 AddressSanitizer + UndefinedBehaviorSanitizer gate
make -C runner test_asan_strict

# Go Control Plane race detector
cd control-plane && go test -race ./...

# Isolated 8-container Docker verification lab (Postgres 5099, MinIO WORM, Squid proxy, Linux/Alpine/Wine targets)
bash scripts/lab/run_all_prod_grade_tests.sh --start-lab --stop-lab
```

---

## 9. Repository Layout

```text
Ric0/
├── GEMINI.md                 # Binding engineering honesty, Port 5099 & safety rules
├── SECURITY.md               # Authorized-use policy & vulnerability reporting
├── CONTRIBUTING.md           # Contributor workflow & CI verification gates
├── CODE_OF_CONDUCT.md        # Contributor Covenant v2.1
├── CHANGELOG.md              # Keep-a-Changelog release history
├── LICENSE                   # MIT License
├── Makefile                  # Unified Go, C11, and Python build/test orchestration
├── api/                      # Protobuf v3 and OpenAPI 3.0 contracts
├── control-plane/            # Go Control Plane, CLI (rico), server, MCP server, loadbench
├── deployments/              # Docker Compose (Port 5099), SQL migrations, systemd units
├── docs/                     # Architecture, usage guide, threat model, lab & benchmarks
├── playbooks/                # 50 declarative multi-stage DAG validation playbooks
├── plugins/                  # 1,192 plugin manifests, C11 SDK v4, Python validation SDK
├── runner/                   # Pure C11 Ephemeral Runner, Linux/Windows HAL, 11 catalogs
├── scripts/                  # Docker lab runners, smoke tests & AI skill installer
├── services/                 # Optional runtime sidecars (dom-sidecar Chrome CDP)
├── skills/                   # 8 AI agent skills & multi-engine discovery manifest
└── tests/                    # Platform-level E2E, integration, security & libFuzzer suites
```

---

## 10. Documentation, Contributing & Legal Notice

### Documentation Index
- [Documentation Hub](docs/README.md)
- [Usage Guide & Command Reference](docs/USAGE_GUIDE.md)
- [System Architecture](docs/architecture/ARCHITECTURE.md)
- [Native Go MCP Server (`52` Tools · `10` Resources · `8` Prompts)](docs/architecture/native_go_mcp_server.md)
- [Plugin Coverage Matrix (`1,192` Manifests · `1,191` C11 Probes)](docs/architecture/plugin_coverage_matrix.md)
- [Threat Model & Security Boundaries](docs/security/THREAT_MODEL.md)
- [Multi-Node Verification Lab](docs/VERIFICATION_LAB.md)
- [Empirical Verification Report](docs/benchmarks/VERIFICATION_REPORT.md) & [Port 5099 Load Benchmark](docs/benchmarks/LOAD_SCALE_BENCHMARK.md)

### Contributing
Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [GEMINI.md](GEMINI.md) for coding standards, Port `5099` enforcement, Zero-Residue requirements, and required CI verification gates (`golangci-lint`, `cppcheck`, `clang-tidy`, ASan/UBSan, Valgrind, `ruff`, `bandit`).

### Authorized Use & License
Ric0 is designed **exclusively for authorized security testing, purple-team control validation, and defensive engineering**. Unauthorized testing against third-party systems is illegal and strictly prohibited. See [SECURITY.md](SECURITY.md) for responsible disclosure and authorized-use rules.

Released under the [MIT License](LICENSE).
