# Ric0 — System Architecture

> **Platform Identity:** Evidence-Driven Security Validation Platform  
> **Primary KPIs:** $\max \text{Evidence Fidelity}$ (cryptographically verifiable forensic proof) and $\min \text{System Residue}$ (zero host artifacts or operational disruption)

---

## 1. High-Level Topology

Ric0 separates orchestration, execution, storage, and AI-assisted analysis into distinct, fail-closed trust zones:

```mermaid
flowchart LR
    subgraph Clients ["Operators & AI Agents"]
        CLI["rico CLI"]
        MCPClient["AI Agents\n(Claude / Gemini / Cursor)"]
    end

    subgraph CP ["Control Plane (Go 1.23+)"]
        API["REST / gRPC mTLS API"]
        MCP["Native Go MCP Server\n52 Tools · 10 Resources · 8 Prompts"]
        Scope["Fail-Closed Scope Gatekeeper\n(Ed25519 + CRL)"]
        FSM["Deterministic Validation FSM\n& DAG Playbook Engine"]
        Queue["Priority JobQueue\n& Subnet Token-Bucket Limiter"]
        OAST["Scoped OAST Listeners\n(HTTP / DNS / SMTP)"]
        Detect["Closed-Loop EDR / SIEM\nCorrelator"]
        Ledger["WORM Audit Ledger\n(SHA-256 + RFC 6962 Merkle)"]
    end

    subgraph Storage ["Persistence Layer"]
        PG[("PostgreSQL 16\nMandatory Port 5099")]
        WORM[("S3 / MinIO WORM Vault")]
    end

    subgraph Target ["Authorized Target Host"]
        Runner["Ephemeral Runner (Pure C11)\nBounded Arena · Zero Deps"]
        Probes["1,191 Compiled C11 Probes\n(11 Domain Catalogs)"]
        Controls["Defensive Controls\n(EDR / SIEM / WAF / IAM / K8s)"]
    end

    CLI --> API
    MCPClient <-- "JSON-RPC 2.0\n(stdio / HTTP SSE)" --> MCP
    API --> Scope
    MCP --> Scope
    Scope --> FSM --> Queue
    FSM --> Ledger
    FSM --> Detect
    FSM --> OAST
    Ledger <--> PG
    Ledger <--> WORM
    Queue <-- "Wire Protocol v3\n(X25519 + Ed25519 + ChaCha20-Poly1305\nDirect TCP or WSS via HTTP CONNECT)" --> Runner
    Runner --> Probes --> Controls
    Probes -- "Signed Evidence Artifacts" --> Runner
```

---

## 2. Core Components

### 2.1. Go Control Plane (`control-plane/`)
- **Deterministic Validation FSM:** Enforces strict state transitions (`PENDING` → `SCOPE_VALIDATING` → `QUEUED` → `DISPATCHED` → `RUNNING` → `EVIDENCE_COLLECTED` → `CLEANUP_ORDERED` → `COMPLETED`). No run reaches `COMPLETED` until post-execution cleanup is verified.
- **Fail-Closed Scope Gatekeeper:** Evaluates CIDR allowlists, explicit blocklists, forbidden ports (including PostgreSQL `5432`), time windows, Ed25519 signatures, and the in-memory/persisted Certificate Revocation List (CRL).
- **Non-Blocking Priority JobQueue & Rate Limiter:** Per-subnet (`/24` IPv4, `/64` IPv6) token-bucket throttling with min-heap cooldown offloading so rate-limited subnets never cause Head-of-Line (HoL) blocking for healthy targets.
- **Master/Slave Clustering & Web Sharding:** Regional Slaves connect to Master Control Planes over mutual-TLS gRPC (`:9443`), enabling segmented DMZ/cloud validation and automatic FNV-sharded distributed web scanning (`mcp-autonomous-scan`, `RunDistributedAutonomousScan`).
- **DAG Playbook & Autonomous WebProbe Engines (`playbooks/`, `internal/webprobe/`):** Executes `52` declarative YAML DAG playbooks alongside the unified `TargetSurfaceModel` autonomous web/API pipeline (`152` built-in HTTP YAML templates, HTTP/2 single-packet race, desync/cache, deep GraphQL/WebSocket/gRPC, JWT/OAuth2/OIDC, live `OASTBroker`, and resumable `scan_checkpoints`).
- **Native Go MCP Server (`bin/rico-mcp`):** Exposes `101` tools, `37` resources, and `24` prompts over `stdio` or HTTP/SSE, backed by PostgreSQL Port `5099` governance storage and ChaCha20-Poly1305 encrypted auth profiles. See [Native Go MCP Server](native_go_mcp_server.md) and [WebProbe vs. C11 Runner Boundary](webprobe_c11_boundary.md).
- **Closed-Loop Detection & OAST (`internal/detection/`, `internal/oast/`):** Correlates executed probe telemetry with Wazuh, CrowdStrike Falcon, Microsoft Defender for Endpoint/Identity, and Splunk, and provides scoped out-of-band HTTP/DNS/SMTP callback verification.

### 2.2. Pure C11 Ephemeral Runner (`runner/`)
- **Zero External Dependencies:** Written in strict ISO C11 (`-Wall -Wextra -Werror -pedantic`) with zero runtime dependency on Python, JVM, .NET, or dynamic OpenSSL libraries; statically buildable with `musl-libc`, and includes pure-C11 HTTP/2 HPACK, gzip/DEFLATE, chunked decoding, and 3xx redirect handling (`rico_http_codec.c`).
- **Bounded Memory Arena (`arena.c`):** Bump-pointer allocation prevents heap fragmentation and bounds total memory usage (`< 6 MB` peak RSS observed with `4 MB` arena).
- **Cross-Platform HAL (`runner/src/hal/`):** Abstracts process isolation, networking, secure memory wiping, monotonic time, and local interface verification across Linux (`prctl`, POSIX signals, `explicit_bzero`) and Windows (Win32 Job Objects with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `SecureZeroMemory`).
- **Dual-Stage Scope Verification (`scope.c`):** Before executing any task, the runner independently verifies the Ed25519 signature over the canonical JSON scope payload, checks clock drift (`±60 s`), expiry, local NIC IP match, and CRL revocation status.
- **Compiled Probe Catalog (`1,191` Pure C11 Probes):** 11 catalogs covering MITRE ATT&CK, AppSec/API, WebLogic, Active Directory, Cloud, Kubernetes, Network, Protocol, Client, and CI/CD domains. See [Plugin Coverage Matrix](plugin_coverage_matrix.md).

### 2.3. Wire Protocol v3 (`control-plane/pkg/protocol/` & `runner/src/protocol.c`)
- **Mutual Cryptographic Handshake:** Ephemeral X25519 key exchange authenticated with Ed25519 identity keys.
- **Authenticated Encryption:** RFC 8439 ChaCha20-Poly1305 AEAD over binary framed messages with Additional Authenticated Data (AAD) header binding.
- **Anti-Replay Protection:** Strict monotonic sequence tracking with RFC 6479 sliding-window replay rejection.
- **Enterprise Egress Transport:** Supports direct TCP and RFC 6455 WebSocket (`wss://`) encapsulation through authenticated HTTP CONNECT / SSL-inspection proxies while preserving end-to-end inner AEAD authentication.

### 2.4. Data Layer & WORM Evidence Ledger (`deployments/migrations/` & `internal/evidence/`)
- **Mandatory PostgreSQL Port `5099`:** All relational state (`workspaces`, `scopes`, `targets`, `campaigns`, `validation_runs`, `evidence_artifacts`, `audit_ledger`, `detection_records`, `scan_checkpoints`) is stored in PostgreSQL on Port `5099` with ACID guarantees.
- **Tamper-Evident Audit Ledger:** Every state transition and evidence artifact is hashed (SHA-256), chained to the previous block hash (`previous_hash` → `current_block_hash`), attested with Ed25519, and verifiable offline via RFC 6962 Merkle proofs (`rico evidence verify-proof`).
- **WORM Object Vault:** Binary evidence payloads are stored immutably in S3/MinIO object storage separated from relational metadata.

### 2.5. Runtime DOM Sidecar (`services/dom-sidecar/`)
- Optional headless Chrome DevTools Protocol (CDP) sidecar invoked via `rico_dom_audit` to inspect same-origin script bundles, DOM sinks, and runtime client-side defenses on authorized web targets.
