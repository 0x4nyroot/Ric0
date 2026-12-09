# Ric0 — Usage Guide & Command Reference

> **Platform:** Evidence-Driven Security Validation Platform  
> **Scope:** Complete setup, CLI/Server operations, ephemeral C11 runner execution, DAG playbooks, WORM evidence verification, and MCP integration.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [System Requirements & Build](#2-system-requirements--build)
3. [Database Setup (Mandatory Port 5099)](#3-database-setup-mandatory-port-5099)
4. [Starting the Control Plane](#4-starting-the-control-plane)
5. [Authorization & Fail-Closed Scope Engine (`rico scope`)](#5-authorization--fail-closed-scope-engine-rico-scope)
6. [Plugin Catalog & Recommender (`rico plugin` & `rico recommend`)](#6-plugin-catalog--recommender-rico-plugin--rico-recommend)
7. [Running Validation Tests (`rico test`)](#7-running-validation-tests-rico-test)
8. [In-Memory Execution with the C11 Ephemeral Runner (`rico-runner`)](#8-in-memory-execution-with-the-c11-ephemeral-runner-rico-runner)
9. [Web & Backend API Security Validation (AppSec Probes)](#9-web--backend-api-security-validation-appsec-probes)
10. [Multi-Target Validation Campaigns (`rico campaign`)](#10-multi-target-validation-campaigns-rico-campaign)
11. [WORM Forensic Evidence & Merkle Verification (`rico evidence`)](#11-worm-forensic-evidence--merkle-verification-rico-evidence)
12. [Closed-Loop EDR / SIEM Correlation (`rico detection`)](#12-closed-loop-edr--siem-correlation-rico-detection)
13. [Distributed Master/Slave Clustering & mTLS PKI (`rico cluster` & `rico slave`)](#13-distributed-masterslave-clustering--mtls-pki-rico-cluster--rico-slave)
14. [Model Context Protocol (MCP) Integration (`rico mcp` / `rico-mcp`)](#14-model-context-protocol-mcp-integration-rico-mcp--rico-mcp)
15. [Troubleshooting & Quick Tips](#15-troubleshooting--quick-tips)

---

## 1. Architecture Overview

Ric0 is an **Evidence-Driven Security Validation Platform** designed to empirically test defensive controls (WAF, EDR, SIEM, DLP, IAM, and network segmentation) using deterministic, atomic, zero-residue validation probes rather than persistent C2 or exploitation frameworks.

The platform consists of three core layers:

- **Control Plane (`rico-server` / `rico`):** Written in Go (1.23+); manages task orchestration, deterministic validation FSM, autonomous Web/API pentest workflows (`webprobe`), PostgreSQL (Port `5099`) persistence, SHA-256 WORM audit ledger, mTLS gRPC clustering, REST API, and the Native Go MCP server (`101` tools, `37` resources, `24` prompts).
- **Ephemeral Runner (`rico-runner`):** Written in pure C11 with zero external runtime dependencies (statically buildable with `musl-libc`); executes in-memory inside bounded arenas, wipes sensitive memory with `explicit_bzero` / `SecureZeroMemory`, and exits cleanly with zero system residue.
- **Validation Plugin & Playbook Library (`plugins/` & `playbooks/`):** `1,192` declarative `plugin.yaml` manifests (`1,191` compiled pure C11 probes across 11 runner catalogs and 13 MITRE ATT&CK tactic directories) plus `52` multi-stage DAG validation playbooks.

See [System Architecture](architecture/ARCHITECTURE.md) for component diagrams and protocol details.

---

## 2. System Requirements & Build

### Prerequisites

- **OS:** Linux (Ubuntu 22.04+ / Debian 12+) or macOS
- **C Toolchain:** `gcc` or `clang`, `make`, and `musl-tools` (optional, for static musl builds)
- **Languages:** Go `1.23+`, Python `3.10+` (for SDK/validation test suites)
- **Containers:** Docker & Docker Compose v2 (optional for PostgreSQL Port `5099` and lab mode; not required in `--dev` in-memory mode)

### Build from Source

From the repository root:

```bash
# Build all binaries (rico, rico-server, rico-runner, rico-mcp) into bin/
make all
```

Generated binaries under `bin/`:

- `bin/rico` — Unified operator CLI
- `bin/rico-server` — Control Plane orchestration server
- `bin/rico-runner` — Pure C11 Ephemeral Runner binary
- `bin/rico-mcp` — Native Go Model Context Protocol (MCP) server for AI agents

### Running Test Suites

```bash
# Run Go, C, and Python test suites
make test

# Run C runner AddressSanitizer + UndefinedBehaviorSanitizer checks
make -C runner test_asan_strict
```

---

## 3. Database Setup (Mandatory Port 5099)

> [!IMPORTANT]
> **Mandatory Database Port Policy ([`GEMINI.md`](../GEMINI.md)):**  
> PostgreSQL must **never** run on the default port `5432`. Ric0 strictly enforces **Port `5099`** across Docker configurations, connection builders, CLI commands, and integration tests.

```bash
# 1. Start the PostgreSQL 16 container on Port 5099
./bin/rico db up

# 2. Verify connectivity and Port 5099 enforcement
./bin/rico db status
./bin/rico db ping

# 3. Apply database schema migrations
./bin/rico db migrate

# Stop and clean up the database container when finished:
# ./bin/rico db down
```

---

## 4. Starting the Control Plane

### A) Standalone / Development Mode

```bash
# Full mode backed by PostgreSQL (Port 5099):
./bin/rico server start \
  --db-host 127.0.0.1 \
  --db-port 5099 \
  --db-user rric00_admin \
  --db-pass rric00_secure_pass \
  --db-name rric00_evidence_db \
  --http-addr :8080 \
  --wire-addr :8443

# In-memory zero-DB mode for quick local development:
./bin/rico server start --dev --http-addr :8080 --wire-addr :8443
```

### B) Master Cluster Mode

For multi-zone environments (DMZ, Cloud, On-Prem), run the central Master with gRPC mTLS:

```bash
./bin/rico server start \
  --role master \
  --master-id master-01 \
  --grpc-addr :9443 \
  --http-addr :8080 \
  --wire-addr :8443 \
  --mtls-auto-gen-dir .rric00/pki
```

Default listening endpoints:

- `http://127.0.0.1:8080/healthz` — Health check and REST API
- `tcp://127.0.0.1:8443` — Wire Protocol v3 C Runner listener
- `tcp://127.0.0.1:9443` — Master/Slave mTLS gRPC listener

---

## 5. Authorization & Fail-Closed Scope Engine (`rico scope`)

> [!CAUTION]
> **Fail-Closed Principle:**  
> No probe may execute against an unauthorized IP, CIDR, port, or expired execution window. Any request lacking a valid Ed25519-signed scope authorization terminates immediately with `SCOPE_VIOLATION`.

```bash
# 1. Create an authorized target scope
./bin/rico scope create \
  --name "Staging Web & API Scope" \
  --cidr "192.0.2.0/24,127.0.0.1/32" \
  --window-hours 72 \
  --org "Security Engineering"

# 2. List registered scopes
./bin/rico scope list

# 3. Synchronize Master Ed25519 signing key with the database
./bin/rico scope sync-key

# 4. Emergency revocation (killswitch) for a signed scope token
./bin/rico scope revoke --token <SCOPE_TOKEN_UUID>

# 5. Inspect active revocations (CRL)
./bin/rico scope list-revocations
```

---

## 6. Plugin Catalog & Recommender (`rico plugin` & `rico recommend`)

Ric0 ships `1,192` validation plugin manifests (`1,191` compiled pure C11 probes covering MITRE ATT&CK, AppSec/API, WebLogic/Business Logic, Active Directory, Cloud, Kubernetes, Network, Protocol, Client, and CI/CD domains). See [Plugin Coverage Matrix](architecture/plugin_coverage_matrix.md) for the exact breakdown.

```bash
# 1. List all registered plugins
./bin/rico plugin list

# 2. Validate a plugin manifest against Schema v3.x
./bin/rico plugin validate plugins/initial_access/t1190_waf_sql_injection/plugin.yaml

# 3. Get candidate probe recommendations for a target profile
./bin/rico recommend \
  --os linux \
  --privilege unprivileged \
  --scenario linux_web_dmz \
  --tactic initial_access \
  --limit 5
```

---

## 7. Running Validation Tests (`rico test`)

Validation probes run atomically with automatic post-execution cleanup and zero-residue verification:

```bash
# Run a system discovery validation probe (T1082)
./bin/rico test run --plugin t1082

# Emit structured JSON output for process discovery (T1057)
./bin/rico test run -p t1057 --json

# Pass explicit runtime parameters (T1016)
./bin/rico test run -p t1016 --params '{"inspect_interfaces":true}'

# Enforce an explicit execution timeout (seconds)
./bin/rico test run -p t1082 --timeout 15
```

---

## 8. In-Memory Execution with the C11 Ephemeral Runner (`rico-runner`)

`rico-runner` executes probes directly in bounded RAM arenas without dropping persistent binaries, cron jobs, services, or registry keys.

### A) Local In-Memory Mode

```bash
# 1. Run built-in arena, crypto, and self-integrity checks
./bin/rico-runner --self-test

# 2. List all compiled native C11 probes in the runner binary
./bin/rico-runner --catalog

# 3. Execute a single native probe directly
./bin/rico-runner --probe plugin-mitre-t1082-sysinfo

# 4. Run runner smoke checks via the unified CLI
./bin/rico runner test
```

### B) Network Agent Mode (Wire Protocol v3)

The runner establishes an outbound-only AEAD-encrypted tunnel (X25519 + Ed25519 + ChaCha20-Poly1305) to the Control Plane:

```bash
# Direct Wire Protocol v3 connection
./bin/rico-runner \
  --server 127.0.0.1 \
  --port 8443 \
  --cp-key <CONTROL_PLANE_ED25519_HEX_KEY> \
  --timeout 60

# Outbound connection over an enterprise HTTP CONNECT proxy + WebSocket framing
./bin/rico-runner \
  --server 198.51.100.10 \
  --port 8443 \
  --proxy-host 198.51.100.254 \
  --proxy-port 8080 \
  --websocket
```

---

## 9. Web & Backend API Security Validation (AppSec Probes)

Ric0 includes `400` pure C11 `appsec_*` probes and `60` `weblogic_*` probes for validating WAFs, reverse proxies, APIs, GraphQL/gRPC services, OAuth/JWT flows, and backend business logic.

> [!TIP]
> **Fail-Closed HTTP Calibration ([`GEMINI.md`](../GEMINI.md) Section 7.3):**  
> Probes never rely on rigid hardcoded paths — use `target_path` and `api_prefix` at runtime. Responses returning `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), or `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) are classified explicitly as fail-closed outcomes rather than false-positive vulnerabilities.

### Example 1: Login Rate-Limit Enforcement

```bash
./bin/rico-runner \
  --probe plugin-appsec-041-api_login_rate_limit \
  --params '{"target_host":"127.0.0.1","target_port":8080,"target_path":"/api/v1/auth/login"}'
```

### Example 2: Empty Bearer Token Rejection

```bash
./bin/rico-runner \
  --probe plugin-appsec-047-api_bearer_empty \
  --params '{"target_host":"127.0.0.1","target_port":8080,"target_path":"/api/v1/user/profile"}'
```

### Example 3: Sensitive Configuration Disclosure (`.env`)

```bash
./bin/rico-runner \
  --probe plugin-appsec-070-leak_env_file \
  --params '{"target_host":"127.0.0.1","target_port":8080}'
```

### Example 4: Autonomous Web/API Pentest CLI (`rico scan`, `rico templates`, `rico proxy`, `rico retest`)

```bash
# 1. Sync external Nuclei HTTP CVE templates into local cache (~/.rric00/templates/cache)
./bin/rico templates sync --source /path/to/nuclei-templates/http
./bin/rico templates list

# 2. Optional: capture authenticated browser/mobile HTTPS + WebSocket traffic into HAR
./bin/rico proxy init-ca
./bin/rico proxy start --listen 127.0.0.1:8888 --out captured.har

# 3. Run autonomous pentest with Ed25519 scope enforcement, OAST, checkpoint resume, HTML report & WORM DB
./bin/rico scan \
  --host 127.0.0.1 --port 3000 \
  --openapi /openapi.json \
  --local-oast --persist-db \
  --checkpoint-file ./scan.ckpt.json --resume \
  --format html --out report.html

# 4. Re-verify remediated findings from saved report JSON (fail-closed 404/429 calibration)
./bin/rico retest --report scan_report.json
```

---

## 10. Multi-Target Validation Campaigns (`rico campaign`)

```bash
# 1. Create a multi-probe validation campaign
./bin/rico campaign create \
  --name "Q4 Perimeter Control Validation" \
  --profile "Enterprise ATT&CK"

# 2. List existing campaigns
./bin/rico campaign list

# 3. Inspect real-time execution status
./bin/rico campaign status --id <CAMPAIGN_UUID>

# 4. Export a MITRE ATT&CK coverage matrix for the campaign
./bin/rico campaign matrix --id <CAMPAIGN_UUID>
```

---

## 11. WORM Forensic Evidence & Merkle Verification (`rico evidence`)

Every completed run records SHA-256 hashed artifacts and an append-only, Ed25519-attested WORM audit ledger block with RFC 6962 Merkle proofs:

```bash
# 1. List recorded forensic evidence artifacts
./bin/rico evidence list

# 2. Download an evidence artifact payload
./bin/rico evidence get <ARTIFACT_ID> --out /tmp/evidence_artifact.bin

# 3. Verify cryptographic hash integrity (tamper check)
./bin/rico evidence verify <ARTIFACT_ID>

# 4. Export a self-contained cryptographic audit dossier
./bin/rico evidence export <RUN_ID> --out audit_dossier.json

# 5. Offline verification without database access
./bin/rico evidence verify-proof audit_dossier.json
```

---

## 12. Closed-Loop EDR / SIEM Correlation (`rico detection`)

Validate whether configured defensive telemetry platforms (CrowdStrike Falcon, Microsoft Defender for Endpoint/Identity, Splunk, Wazuh) detected or blocked an executed probe:

```bash
# 1. Verify SIEM/EDR provider connectivity
./bin/rico detection ping --source wazuh

# 2. Correlate a validation run against provider telemetry
./bin/rico detection correlate --run-id <RUN_UUID> --source wazuh

# 3. Inspect recorded verdicts (BLOCKED / DETECTED / MISSED)
./bin/rico detection list --run-id <RUN_UUID>
```

---

## 13. Distributed Master/Slave Clustering & mTLS PKI (`rico cluster` & `rico slave`)

### A) PKI & Tenant Onboarding

```bash
# 1. Initialize the Cluster CA and issue Master/Slave/MCP mTLS certificates
./bin/rico cluster pki init --out .rric00/pki
./bin/rico cluster pki issue --ca-dir .rric00/pki --role master --hosts "localhost,127.0.0.1,cluster.rico.internal"
./bin/rico cluster pki issue --ca-dir .rric00/pki --role slave --name slave-dmz-banking --zone "dmz-banking"

# 2. Or provision a tenant workspace, authorized CIDR scope (PG 5099), and cert bundle in one command
./bin/rico cluster onboard \
  --org "Finance Inventory" \
  --zone "dmz-banking" \
  --cidr "10.20.0.0/24" \
  --master-addr "198.51.100.10:9443"
```

### B) Starting a Regional Slave Node

```bash
./bin/rico slave start \
  --master-addr 198.51.100.10:9443 \
  --zone "dmz-banking" \
  --region "eu-central-1" \
  --wire-addr :8443 \
  --mtls-ca .rric00/pki/ca.crt \
  --mtls-cert .rric00/pki/slave-dmz-banking.crt \
  --mtls-key .rric00/pki/slave-dmz-banking.key
```

---

## 14. Model Context Protocol (MCP) Integration (`rico mcp` / `rico-mcp`)

Ric0 provides a native Go MCP server exposing `101` tools, `37` resources, and `24` prompts over `stdio` or streamable HTTP/SSE for AI agents (Claude Code, Gemini CLI, Antigravity, Cursor, Windsurf).

```bash
# Inspect all exposed MCP tools, resources, and prompts
./bin/rico mcp info

# Start MCP server over standard I/O (stdio)
./bin/rico mcp serve

# Or start over Streamable HTTP/SSE transport
./bin/rico mcp serve --transport http --http-addr 127.0.0.1:8090
```

### Example MCP Client Configuration (`claude_desktop_config.json` / `.mcp.json`)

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

See [Native Go MCP Server Architecture](architecture/native_go_mcp_server.md) for the complete list of MCP tools, resources, and prompts.

---

## 15. Troubleshooting & Quick Tips

- **Environment Readiness Check:** Run `./bin/rico doctor` (or `./bin/rico doctor --mcp-config` for a ready-to-copy MCP JSON snippet) to verify binaries, plugin/playbook catalogs, MCP capabilities, and PostgreSQL Port `5099` compliance in one read-only pass.
- **Database Connection Refused:** Verify PostgreSQL is running on **Port `5099`** (`./bin/rico db ping`). Port `5432` is intentionally rejected.
- **`SCOPE_VIOLATION` Errors:** Authorize the target IP or CIDR via `./bin/rico scope create` before dispatching probes.
- **Memory Safety Audits:** Run `make -C runner test_asan_strict` to verify zero leaks and zero undefined behavior in C11 probes.
- **Command Help:** Append `--help` to any subcommand (e.g., `./bin/rico runner start --help`).
