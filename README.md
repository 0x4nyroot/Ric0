<p align="center">
  <img src="assets/banner.png" alt="Ric0" width="220" />
</p>

# Ric0 — Evidence-Driven Security Validation Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.23+](https://img.shields.io/badge/Go-1.23+-00ADD8.svg)](control-plane/go.mod)
[![C11 Static Runner](https://img.shields.io/badge/Runner-Pure%20C11-555555.svg)](runner/)

> **Architecture Stage:** Refactor / Production-Readiness Architecture Transformation  
> **Documentation Hub:** [docs/README.md](docs/README.md) · [Usage Guide](docs/USAGE_GUIDE.md) · [System Architecture](docs/architecture/ARCHITECTURE.md) · [Threat Model](docs/security/THREAT_MODEL.md)  
> **Engineering Rules:** [GEMINI.md](GEMINI.md) · **Security Policy:** [SECURITY.md](SECURITY.md)

---

## 1. Overview

**Ric0** is an **Evidence-Driven Security Validation Platform** built to empirically verify whether enterprise defensive controls (EDR, SIEM, WAF, DLP, IAM, Kubernetes RBAC, and network segmentation) actually detect or block real adversary techniques — using deterministic, atomic, zero-residue validation probes.

Unlike traditional C2 frameworks or exploit kits, Ric0 never installs persistence, rootkits, or destructive payloads. Its primary KPIs are **maximum evidence fidelity** (cryptographically signed, tamper-evident forensic proof) and **zero host residue**.

### Core Capabilities

- **1,191 Compiled Pure C11 Probes (`1,192` Manifests):** Covering `13` MITRE ATT&CK tactic directories and `11` runner catalogs (Core MITRE, Batch 6 MITRE, `400` AppSec/API, `60` WebLogic, `55` Active Directory, `45` Cloud, `40` Kubernetes, `35` Network, `30` Protocol, `30` Client, `25` CI/CD). See [Plugin Coverage Matrix](docs/architecture/plugin_coverage_matrix.md).
- **50 Declarative DAG Validation Playbooks:** Multi-stage orchestration scenarios under [`playbooks/`](playbooks/).
- **Native Go MCP Server (`52` Tools · `10` Resources · `8` Prompts):** Direct integration for AI agents (Claude Code, Gemini CLI, Antigravity, Cursor, Windsurf) over `stdio` or HTTP/SSE. See [MCP Server Architecture](docs/architecture/native_go_mcp_server.md).
- **Dual-Stage Fail-Closed Scope Gatekeeper:** Out-of-scope, unsigned, expired, or CRL-revoked executions fail closed with `SCOPE_VIOLATION` in both the Go Control Plane and the C11 Runner (Ed25519 signature + clock drift `±60 s` + local NIC IP binding).
- **Zero-Residue Ephemeral C11 Runner:** Zero external runtime dependencies (statically buildable with `musl-libc`), bounded bump-pointer memory arenas (`memory_arena_t`), cross-platform Linux/Windows HAL, and explicit memory wiping (`explicit_bzero` / `SecureZeroMemory`).
- **Tamper-Evident WORM Audit Ledger:** PostgreSQL (strictly **Port `5099`**) + S3/MinIO WORM object vault with SHA-256 hash chaining, Ed25519 attestation, and offline RFC 6962 Merkle proofs.
- **Closed-Loop EDR/SIEM & OAST Correlation:** Correlates validation runs with Wazuh, CrowdStrike Falcon, Microsoft Defender for Endpoint/Identity, Splunk, and scoped HTTP/DNS/SMTP OAST callbacks.

---

## 2. System Architecture

```mermaid
flowchart LR
    subgraph Clients ["Operators & AI Agents"]
        CLI["rico CLI"]
        MCPClient["AI Agents (MCP)"]
    end

    subgraph CP ["Control Plane (Go 1.23+)"]
        API["REST / gRPC mTLS / MCP Server"]
        Scope["Fail-Closed Scope Gatekeeper"]
        FSM["Validation FSM & DAG Engine"]
        Ledger["WORM Evidence Ledger"]
    end

    subgraph Storage ["Persistence Layer"]
        DB[("PostgreSQL 16\nMandatory Port 5099")]
    end

    subgraph Target ["Authorized Target Host"]
        Runner["Ephemeral Runner (Pure C11)"]
        Probes["1,191 Compiled C11 Probes"]
        Defenses["Defensive Controls\n(EDR / SIEM / WAF / IAM)"]
    end

    CLI --> API
    MCPClient --> API
    API --> Scope --> FSM --> Ledger
    Ledger <--> DB
    FSM <-- "Wire Protocol v3\n(X25519 + Ed25519 + ChaCha20-Poly1305)" --> Runner
    Runner --> Probes --> Defenses
    Probes -- "Signed Evidence" --> Runner
```

| Layer | Technology | Responsibility |
| :--- | :--- | :--- |
| **Control Plane** | Go `1.23+` | Deterministic FSM, non-blocking priority job queue, per-subnet token-bucket limiter, fail-closed scope gatekeeper, Master/Slave mTLS gRPC clustering, REST API, Native MCP server. |
| **Ephemeral Runner** | Pure C11 (`musl`/GCC) | Zero-dependency in-memory probe execution, bounded arena allocator, Linux/Windows HAL, Wire Protocol v3 (direct TCP & `wss://` over HTTP CONNECT proxy), emergency memory wipe. |
| **Plugins & Playbooks** | Pure C11 + YAML v3.1 | `1,192` declarative manifests, `1,191` compiled C11 probes (5-phase lifecycle), `50` DAG playbooks, and optional runtime Chrome CDP DOM sidecar (`services/dom-sidecar`). |
| **Storage & Evidence** | PostgreSQL (`5099`) + S3 WORM | ACID state persistence, append-only SHA-256 hash-chained audit ledger, RFC 6962 Merkle proofs, immutable artifact vault. |

---

## 3. Repository Layout

```text
Ric0/
├── GEMINI.md                 # Binding engineering honesty, Port 5099 & safety rules
├── SECURITY.md               # Authorized-use policy & vulnerability reporting
├── CONTRIBUTING.md           # Contribution workflow & CI verification gates
├── LICENSE                   # MIT License
├── Makefile                  # Unified Go, C11, and Python build/test targets
├── api/                      # Protobuf v3 and OpenAPI 3.0 contracts
├── control-plane/            # Go Control Plane, CLI (rico), server, MCP server, loadbench
├── deployments/              # Docker Compose (Port 5099), SQL migrations, systemd units
├── docs/                     # Architecture, usage guide, threat model, lab & benchmarks
├── playbooks/                # 50 declarative multi-stage DAG validation playbooks
├── plugins/                  # 1,192 plugin manifests, C11 SDK v4, Python validation SDK
├── runner/                   # Pure C11 Ephemeral Runner, HAL (Linux/Windows), 11 catalogs
├── scripts/                  # Lab orchestration, smoke tests, skill installer
├── services/                 # Optional runtime sidecars (dom-sidecar)
├── skills/                   # 8 AI agent skills & discovery manifest (skills.yaml)
└── tests/                    # Platform-level E2E, integration, security & fuzzing suites
```

---

## 4. Quickstart

### Prerequisites

- **Go:** `1.23+`
- **C Toolchain:** `gcc` or `clang`, `make` (optional: `musl-tools` for static builds)
- **Python:** `3.10+` (`pytest` for SDK/skill test suites)
- **Docker:** Docker Engine + Compose v2 (optional; not needed in `--dev` in-memory mode)

### Build All Binaries

```bash
make all
```

Builds four binaries into `bin/`:
- `bin/rico` — Unified operator CLI
- `bin/rico-server` — Control Plane server
- `bin/rico-runner` — Pure C11 Ephemeral Runner
- `bin/rico-mcp` — Native Go MCP server (`stdio` / HTTP SSE)

### Run Locally

```bash
# 1. Quick Zero-DB development mode (in-memory Control Plane)
./bin/rico server start --dev

# 2. Full mode with PostgreSQL (strictly Port 5099)
./bin/rico db up
./bin/rico db migrate
./bin/rico server start

# 3. Inspect the compiled native C11 probe catalog & run self-tests
./bin/rico-runner --self-test
./bin/rico-runner --catalog

# 4. Run an atomic MITRE validation probe
./bin/rico test run --plugin t1082 --json

# 5. Start the Native Go MCP server (stdio) for AI agents
./bin/rico-mcp
```

### Run Test Suites

```bash
# Full Go, C, and Python test suites
make test

# Strict C11 AddressSanitizer + UndefinedBehaviorSanitizer gate
make -C runner test_asan_strict

# Multi-container verification lab (Docker)
bash scripts/lab/run_all_prod_grade_tests.sh --start-lab --stop-lab
```

---

## 5. Documentation

- [Documentation Hub](docs/README.md)
- [Usage Guide & Command Reference](docs/USAGE_GUIDE.md)
- [System Architecture](docs/architecture/ARCHITECTURE.md)
- [Native Go MCP Server (`52` Tools · `10` Resources · `8` Prompts)](docs/architecture/native_go_mcp_server.md)
- [Plugin Coverage Matrix (`1,192` Manifests · `1,191` C11 Probes)](docs/architecture/plugin_coverage_matrix.md)
- [Threat Model & Security Boundaries](docs/security/THREAT_MODEL.md)
- [Multi-Node Verification Lab](docs/VERIFICATION_LAB.md)
- [Empirical Verification Report](docs/benchmarks/VERIFICATION_REPORT.md) & [Port 5099 Load Benchmark](docs/benchmarks/LOAD_SCALE_BENCHMARK.md)

---

## 6. Legal Notice & License

Ric0 is intended **strictly for authorized security testing, purple-team control validation, and defensive research**. Unauthorized testing against third-party systems is illegal and strictly prohibited. See [SECURITY.md](SECURITY.md) for our authorized-use and vulnerability disclosure policy.

Released under the [MIT License](LICENSE).
