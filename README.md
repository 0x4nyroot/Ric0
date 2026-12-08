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
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-4.0.0-9333ea.svg" alt="Version: 4.0.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="control-plane/go.mod"><img src="https://img.shields.io/badge/Control%20Plane-Go%201.23+-00ADD8.svg" alt="Go 1.23+" /></a>
  <a href="runner/"><img src="https://img.shields.io/badge/Ephemeral%20Runner-Pure%20C11-555555.svg" alt="Pure C11 Runner" /></a>
  <a href="docs/architecture/plugin_coverage_matrix.md"><img src="https://img.shields.io/badge/C11%20Probes-1%2C191%20Compiled-2ea44f.svg" alt="1,191 Compiled Probes" /></a>
  <a href="docs/architecture/native_go_mcp_server.md"><img src="https://img.shields.io/badge/Native%20MCP-101%20Tools%20%C2%B7%2037%20Resources%20%C2%B7%2024%20Prompts-6f42c1.svg" alt="Native Go MCP Server" /></a>
  <a href="GEMINI.md"><img src="https://img.shields.io/badge/PostgreSQL-Port%205099%20Enforced-336791.svg" alt="PostgreSQL Port 5099" /></a>
</p>

---

> **Documentation Hub:** [docs/README.md](docs/README.md) · [Usage Guide](docs/USAGE_GUIDE.md) · [Architecture](docs/architecture/ARCHITECTURE.md) · [Threat Model](docs/security/THREAT_MODEL.md) · [Security Policy](SECURITY.md)

---

## Quick Start

### Ubuntu / Debian / Kali Linux (Official APT Repository)

```bash
curl -fsSL https://0x4nyroot.github.io/Ric0/ric0-archive-keyring.gpg | sudo tee /usr/share/keyrings/ric0-archive-keyring.gpg >/dev/null
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/ric0-archive-keyring.gpg] https://0x4nyroot.github.io/Ric0 stable main" | sudo tee /etc/apt/sources.list.d/ric0.list
sudo apt-get update && sudo apt-get install -y ric0
```

Verify your installation from any directory:

```bash
rico doctor --skip-db
rico plugin list
rico mcp serve
```

> **Other Linux distributions (Arch, Fedora, openSUSE, etc.):**
> ```bash
> curl -fsSL https://raw.githubusercontent.com/0x4nyroot/Ric0/main/scripts/install.sh | sudo bash
> ```

---

## Table of Contents

- [Quick Start](#quick-start)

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

| Dimension | Traditional C2 / Exploit Kits | Ric0 Platform |
| :--- | :--- | :--- |
| **Objective** | Covert persistent access & exploitation | $\max \text{Evidence Fidelity}$ & $\min \text{System Residue}$ |
| **Host Footprint** | Services, cron jobs, registry keys, implants | Ephemeral pure C11 in bounded RAM arenas; **zero persistence** |
| **Authorization** | Operator discretion | **Dual-stage fail-closed** Ed25519 Scope + local NIC match + CRL killswitch |
| **Credential Safety** | LSASS / SAM / NTDS dumps on disk | **`0-byte` dump policy**; read-only ACL checks or single canary + `explicit_bzero` |
| **AppSec Calibration** | Hardcoded routes & noisy false positives | Dynamic `target_path` / `api_prefix` + fail-closed `404` / `429` / `422` classification |
| **Auditability** | Unstructured console logs | SHA-256 WORM Audit Ledger + Ed25519 attestation + offline RFC 6962 Merkle proofs |
| **AI Integration** | Ad-hoc shell script generation | Native Go MCP Server (**`101` tools · `37` resources · `24` prompts**) + `24` guardrail skills |

---

## 2. End-to-End Architecture & Deployment Topology

Ric0 separates **orchestration**, **cryptographic scope enforcement**, **ephemeral target execution**, **immutable storage**, and **AI-agent reasoning** into distinct trust boundaries.

### 2.1. Multi-Zone Master / Slave / Runner Topology

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
    <img src="assets/architecture-dark.svg" alt="Ric0 Multi-Zone Architecture and Trust Boundary Topology" width="100%" />
  </picture>
</p>

### 2.2. Layer Architecture & Runtime Matrix

| Component | Binary / Path | Stack | Port / Transport | Core Responsibilities |
| :--- | :--- | :--- | :--- | :--- |
| **Control Plane** | `rico-server`, `rico` (`control-plane/`) | Go `1.23+` | REST `:8080` · gRPC mTLS `:9443` · Wire `:8443` | 10-state FSM · non-blocking priority queue · per-subnet limiter · Ed25519 scope gatekeeper · EDR/SIEM correlation · OAST listeners |
| **MCP Gateway** | `rico-mcp` (`control-plane/cmd/rico-mcp`) | Go `1.23+` | JSON-RPC `2.0` (`stdio` / HTTP SSE) | `101` tools · `37` resources · `24` prompts · multi-tenant RBAC Bearer auth · ChaCha20-Poly1305 credential vault |
| **Ephemeral Runner** | `rico-runner`, `rico_runner.exe` (`runner/`) | Pure C11 (`musl`/GCC/MinGW) | Wire v3 (`TCP` / `wss://` over proxy) | Zero external runtime deps · bounded memory arena · Linux/Win32 HAL · HTTP/2 HPACK · gzip/chunked · `explicit_bzero` wipe |
| **Web/API & Probes** | `webprobe/`, `plugins/`, `playbooks/` | Go `1.23+` · C11 SDK v4 · YAML | HTTP/2 · gRPC · WS · Memory Arena | Unified `TargetSurfaceModel` · `152` built-in CVE/exposure YAML templates · `1,191` C11 probes · `52` DAG playbooks |
| **Persistence & WORM** | `deployments/migrations/`, `internal/evidence/` | PostgreSQL `16` · S3 / MinIO | **Port `5099`** (enforced) · S3 API | ACID state & `scan_checkpoints` · append-only SHA-256 `audit_ledger` · Ed25519 attestation · RFC 6962 Merkle proofs |
| **DOM Sidecar** *(opt.)* | `services/dom-sidecar/` | Node · Chrome CDP | Local IPC (`rico_dom_audit`, `/crawl`) | Same-origin JS chunk scanner · headless CDP SPA crawler · DOM XSS/Proto/postMessage/Stored XSS verification |

---

## 3. Execution Lifecycle & Wire Protocol v3

### 3.1. Deterministic Control Plane FSM & 5-Phase Probe Contract

No validation run can transition to `COMPLETED` until post-execution cleanup and zero-residue verification have been attested:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lifecycle-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/lifecycle-light.svg" />
    <img src="assets/lifecycle-dark.svg" alt="Ric0 Deterministic Execution Pipeline and 5-Phase Probe Contract" width="100%" />
  </picture>
</p>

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

Ric0 compiles **`1,191` pure C11 validation probes** (`1,192` YAML v3.1 manifests across `13` MITRE ATT&CK tactic directories) directly into `bin/rico-runner`, complemented by **`52` declarative YAML DAG playbooks** (`playbooks/playbook_001..052_*.yaml`).

| Domain | Scope & Controls Validated | Execution Mode | Count |
| :--- | :--- | :--- | :---: |
| **MITRE ATT&CK Enterprise** | Linux, Windows HAL, macOS, privilege boundaries, evasion, persistence & lateral movement | Native C11 (Host / OS) | **`471`** |
| **AppSec & Modern APIs** | WAF/proxy desync, JWT/OAuth2/OIDC/SAML/WebAuthn, BOLA/IDOR, GraphQL, gRPC, SSRF, SQLi/NoSQLi/SSTI/XXE, AI/LLM Gateways | Native C11 (Calibrated HTTP/TLS) | **`400`** |
| **Web Business Logic** | Multi-step workflows, race conditions, coupon/payment & state-machine guardrails | Native C11 (Stateful Flow) | **`60`** |
| **Active Directory** | Kerberos, LDAP, ADCS, GPO, delegation & cross-forest trust boundaries | Native C11 (Read-Only / Canary) | **`55`** |
| **Cloud Infrastructure** | AWS / GCP / Azure IMDSv2, IAM policy boundaries, storage ACLs & metadata | Native C11 (Metadata / Policy) | **`45`** |
| **Kubernetes** | API server auth, RBAC, Pod Security Admission, ServiceAccount & `hostPath` isolation | Native C11 (K8s API / Boundary) | **`40`** |
| **Network Segmentation** | Egress filtering, DNS/TLS perimeter & bounded lateral reachability ($N \le 5$) | Native C11 (Bounded TCP/RST) | **`35`** |
| **Protocol Security** | SMTP, SSH, Redis, SMB, HTTP/2 & TLS hardening checks | Native C11 (Wire / Banner) | **`30`** |
| **Client-Side Security** | CSP, CORS, Cookie flags, WebSocket origin checks & browser headers | Native C11 + Optional CDP | **`30`** |
| **CI/CD Pipelines** | Runner isolation, artifact signing & secret hygiene boundaries | Native C11 (Boundary Audit) | **`25`** |
| **DAG Playbooks** | Multi-stage dependency-gated validation workflows (`playbooks/`) | Go DAG Orchestrator | **`52`** |

<details>
<summary><strong>View internal C11 runner catalog source files (11 catalogs · 1,191 compiled probes)</strong></summary>

| Catalog File (`runner/src/`) | Probes | Catalog File (`runner/src/`) | Probes |
| :--- | :---: | :--- | :---: |
| `probe_catalog_all.c` | `374` | `probe_catalog_k8s.inc` | `40` |
| `probe_catalog_appsec.inc` | `400` | `probe_catalog_net.inc` | `35` |
| `probe_catalog_batch6.inc` | `97` | `probe_catalog_proto.inc` | `30` |
| `probe_catalog_weblogic.inc` | `60` | `probe_catalog_client.inc` | `30` |
| `probe_catalog_ad.inc` | `55` | `probe_catalog_cicd.inc` | `25` |
| `probe_catalog_cloud.inc` | `45` | **Total** | **`1,191`** |

</details>

See [docs/architecture/plugin_coverage_matrix.md](docs/architecture/plugin_coverage_matrix.md) for the full tactic-by-tactic breakdown.

---

## 6. Native Go MCP Server & AI Agent Integration

`bin/rico-mcp` implements **Model Context Protocol (MCP) `2024-11-05`** natively in Go (`stdio` or streamable HTTP/SSE) so external LLM agents reason and plan while Ric0 enforces every cryptographic scope and zero-residue guardrail.

| MCP Surface | Count | Capabilities & Representative Identifiers |
| :--- | :---: | :--- |
| **Workspace, Scope & RBAC** | `21` tools | `rico_workspace_summary`, `rico_scope_policy_upsert`, `rico_scope_validate`, `rico_scope_generate_token`, `rico_rbac_access_check`, `rico_auth_profile_manage` |
| **Catalog & DAG Playbooks** | `8` tools | `rico_plugin_catalog`, `rico_plugin_info`, `rico_plugin_validate`, `rico_recommend_probes`, `rico_playbook_list`, `rico_playbook_run` |
| **Execution, Campaigns & DOM** | `12` tools | `rico_execute_probe`, `rico_run_get`, `rico_run_cancel`, `rico_campaign_plan`, `rico_campaign_run`, `rico_campaign_diff`, `rico_workflow_run`, `rico_dom_audit` |
| **B2B SaaS, API & SPA Audits** | `19` tools | `rico_saas_authz_diff`, `rico_saas_crud_isolation`, `rico_saas_tenant_matrix_audit`, `rico_saas_sso_oidc_audit`, `rico_openapi_synthesize`, `rico_graphql_audit`, `rico_dom_crawl` |
| **Continuous Ops, Drift & SARIF** | `6` tools | `rico_schedule_create`, `rico_schedule_list`, `rico_schedule_toggle`, `rico_drift_evaluate`, `rico_webhook_manage`, `rico_report_sarif_export` |
| **WORM Evidence & Ledger** | `6` tools | `rico_evidence_list`, `rico_evidence_verify`, `rico_evidence_export`, `rico_evidence_dossier`, `rico_ledger_read`, `rico_ledger_verify` |
| **Detection & OAST** | `8` tools | `rico_detection_providers`, `rico_detection_correlate`, `rico_detection_history`, `rico_oast_listener_start`, `rico_oast_register`, `rico_oast_interactions` |
| **Platform Diagnostics** | `5` tools | `rico_runner_status`, `rico_db_status`, `rico_skills_list`, `rico_server_status`, `rico_cluster_status` |
| **Active Pentest, Sync & Reporting** | `16` tools | `rico_autonomous_pentest`, `rico_template_scan`, `rico_template_sync`, `rico_active_fuzz_audit`, `rico_exploit_verify`, `rico_dom_exploit`, `rico_waf_fingerprint`, `rico_auth_session_acquire`, `rico_traffic_import`, `rico_response_diff_audit`, `rico_finding_retest`, `rico_poc_generate`, `rico_finding_recommend_chain`, `rico_perm_graph_analyze`, `rico_report_export`, `rico_sdlc_export` |
| **MCP Resources** | `37` URIs | `rico://rules/gemini`, `rico://plugins/catalog`, `rico://scope/active`, `rico://auth-profiles`, `rico://schedules`, `rico://drift/latest`, `rico://rbac/matrix`, `rico://skills/{name}` |
| **MCP Prompts & Skills** | `24` + `24` | `security_posture_validation`, `full_b2b_saas_validation_engagement`, `cicd_sarif_security_gate`, `posture_drift_triage` + `24` AI skills (`skills/skills.yaml`) |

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

See [docs/architecture/native_go_mcp_server.md](docs/architecture/native_go_mcp_server.md) for the complete 101-tool reference.

---

## 7. Empirical Verification & Measured Benchmarks

All figures below come directly from executable test harnesses in this repository (see [Empirical Verification Report](docs/benchmarks/VERIFICATION_REPORT.md) and [Port 5099 Load Benchmark](docs/benchmarks/LOAD_SCALE_BENCHMARK.md) for hardware specs, methodology, and reproduction commands):

| Verification Gate | Target Threshold | Measured Empirical Result | Harness / Suite |
| :--- | :--- | :--- | :--- |
| **Fail-Closed Scope Matrix** | `0.00%` bypass | **`0.00%`** (`0 / 100` out-of-scope attempts) | `tests/security/test_scope_violation_matrix.go` |
| **C11 Memory Safety** | `0 bytes` leaked | **`0 bytes`** (`definitely` / `indirectly lost: 0`) | Valgrind + `make -C runner test_asan_strict` |
| **Wire Protocol v3 Fuzzing** | `0` crashes | **`0` crashes** (`>= 1,000,000` iterations) | `tests/fuzz/fuzz_protocol_frame.c` (libFuzzer) |
| **Runner Startup Latency** | `< 15.00 ms` | **`P95: 0.488 ms`** (`Min: 0.293 ms`, `Avg: 0.360 ms`) | `runner/tests/benchmark_startup.c` |
| **Runner Memory Footprint** | `< 16 MB` RSS | **`2.6 MB`** baseline · **`5.8 MB`** peak (`4 MB` arena) | `runner/tests/benchmark_memory.c` |
| **Control Plane JobQueue (`-race`)** | `0` races / drops | **`47,511.64 jobs/s`** (`500` producers, `2,500` jobs) | `control-plane/internal/jobqueue` |
| **Live PostgreSQL 16.15 (`:5099`)** | $T = N / \text{Rate}$, `0` leaks | **`2,271.2 runs/s`** rows · **`1,760.9 blocks/s`** WORM · **`862.31 runs/s`** full FSM | `db_load_integration_test.go` · `rico-loadbench` |
| **SSL-Inspection Proxy & Failover** | `100%` AEAD & failover | **`96 / 96`** runs (`P95: 12–17 ms`) · **`278.9 ms`** failover · **`100%`** MITM reject | `enterprise_egress_soak_test.go` |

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

# Run unified autonomous Web/API pentest (HTML + SARIF + resumable checkpoint + PG :5099 WORM)
./bin/rico scan --host 127.0.0.1 --port 3000 --openapi /openapi.json \
  --persist-db --checkpoint-file ./scan.ckpt.json --format html --out report.html

# Sync external Nuclei HTTP CVE templates into cache and verify remediation delta
./bin/rico templates sync --source /path/to/nuclei-templates/http
./bin/rico retest --report scan_report.json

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
├── playbooks/                # 52 declarative multi-stage DAG validation playbooks
├── plugins/                  # 1,192 plugin manifests, C11 SDK v4, Python validation SDK
├── runner/                   # Pure C11 Ephemeral Runner, Linux/Windows HAL, 11 catalogs
├── scripts/                  # Docker lab runners, smoke tests & AI skill installer
├── services/                 # Optional runtime sidecars (dom-sidecar Chrome CDP)
├── skills/                   # 24 AI agent skills & multi-engine discovery manifest
└── tests/                    # Platform-level E2E, integration, security & libFuzzer suites
```

---

## 10. Documentation, Contributing & Legal Notice

### Documentation Index
- [Documentation Hub](docs/README.md)
- [Usage Guide & Command Reference](docs/USAGE_GUIDE.md)
- [System Architecture](docs/architecture/ARCHITECTURE.md)
- [WebProbe vs. C11 Runner Architecture Boundary](docs/architecture/webprobe_c11_boundary.md)
- [Native Go MCP Server (`101` Tools · `37` Resources · `24` Prompts)](docs/architecture/native_go_mcp_server.md)
- [Plugin Coverage Matrix (`1,192` Manifests · `1,191` C11 Probes)](docs/architecture/plugin_coverage_matrix.md)
- [Threat Model & Security Boundaries](docs/security/THREAT_MODEL.md)
- [Multi-Node Verification Lab](docs/VERIFICATION_LAB.md)
- [Empirical Verification Report](docs/benchmarks/VERIFICATION_REPORT.md) & [Port 5099 Load Benchmark](docs/benchmarks/LOAD_SCALE_BENCHMARK.md)

### Contributing
Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [GEMINI.md](GEMINI.md) for coding standards, Port `5099` enforcement, Zero-Residue requirements, and required CI verification gates (`golangci-lint`, `cppcheck`, `clang-tidy`, ASan/UBSan, Valgrind, `ruff`, `bandit`).

### Authorized Use & License
Ric0 is designed **exclusively for authorized security testing, purple-team control validation, and defensive engineering**. Unauthorized testing against third-party systems is illegal and strictly prohibited. See [SECURITY.md](SECURITY.md) for responsible disclosure and authorized-use rules.

Released under the [MIT License](LICENSE).
