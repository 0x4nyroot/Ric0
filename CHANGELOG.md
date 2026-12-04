# Changelog

All notable changes to **Ric0** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all reported metrics strictly adhere to [`GEMINI.md`](GEMINI.md) engineering honesty standards.

---

## [4.0.0] — Open-Source Platform Release

### Added
- **Open-Source Documentation & Governance Suite:** Added MIT [`LICENSE`](LICENSE), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and reorganized [`docs/`](docs/README.md) with clean English architecture, threat model, usage, lab, coverage matrix, and benchmark guides.
- **Expanded Native Go MCP Server (`85` Tools · `37` Resources · `24` Prompts):** Added persistent scope policy/RBAC/workspace governance (`rico_scope_policy_*`, `rico_rbac_*`, `rico_workspace_summary`), ChaCha20-Poly1305 encrypted auth-profile vault (`rico_auth_profile_*`), B2B SaaS multi-tenant/RBAC/CRUD/SSO/webhook/quota/idempotency/invite/ASVS blueprint tools (`rico_saas_*`), OpenAPI synthesis & multipart/GraphQL/CORS/DOM posture audits, recurring validation schedules (`rico_schedule_*`), posture drift evaluation (`rico_drift_evaluate`), HMAC-SHA256 alert webhooks (`rico_webhook_manage`), and SARIF 2.1.0 CI/CD gate export (`rico_report_sarif_export`), backed by PostgreSQL Port `5099` Migration `016`.
- **Operator CLI UX & Readiness Diagnostics:** Added read-only, zero-residue `rico doctor` (`--skip-db`, `--mcp-config`, `--json`) for environment and Port `5099` readiness verification, plus grouped `rico --help` operating modes and copy-paste MCP / Master-Slave examples.
- **Expanded AI Skill Suite (`24` Skills):** Expanded from `8` to `24` domain-specialized AI skills (`skills/skills.yaml`) covering B2B SaaS multi-tenancy, RBAC/scope governance, OpenAPI/GraphQL/gRPC, OAuth/OIDC/SSO, DOM/SPA, OAST/SSRF, business-logic races, multipart uploads, OWASP ASVS compliance, continuous drift, CI/CD pipelines, network protocols, WebLogic enterprise, cluster ops, and executive SARIF reporting.
- **Runtime DOM Audit & SPA Crawler Sidecar:** Added headless Chrome CDP sidecar (`services/dom-sidecar`) with `rico_dom_audit` and `rico_dom_crawl` MCP tools for scanning same-origin script bundles, authenticated SPA routes, and client-side DOM controls.
- **Pure C11 Validation Probe Expansion (`1,191` Compiled Probes · `1,192` Manifests · `52` DAG Playbooks):**
  - Core & Batch 6 MITRE ATT&CK Enterprise probes (`471` probes)
  - Web & Backend API AppSec suite (`400` probes, `appsec_001..400`) with runtime `target_path` / `api_prefix` path calibration and fail-closed `404`/`429`/`422` handling
  - Domain family suites: WebLogic (`60`), Active Directory (`55`), Cloud (`45`), Kubernetes (`40`), Network (`35`), Protocol (`30`), Client (`30`), and CI/CD (`25`)
  - Pure C11 SDK v4 (`rico_probe_v4.h`) with JSON semantic helpers, pure-C TLS 1.3 support, pre-flight auth workflows, and telemetry escaping.
- **Enterprise Verification & Benchmarks:** Added live PostgreSQL 16.15 (Port `5099`) concurrency benchmarks (`rico-loadbench`), SSL-inspection proxy + WebSocket (`wss://`) soak tests, and multi-forest AD/Kerberos + MDI/MDE/CrowdStrike XDR correlation suites.

### Changed
- Removed obsolete internal sprint/phase archive (`plan/`), case-collision duplicates, internal batch tracking files (`PROJECT.md`), and one-off local lab dumps (`reports/`).
- Standardized all public documentation to English with relative repository links and zero personal local paths or email addresses.

### Fixed
- Resolved `cppcheck` (`knownConditionTrueFalse`) false positive in `runner/src/scope.c` (`runner_extract_json_bool`) by isolating whitespace skipping and adding an explicit boundary check.
- Removed tautological `firstErr == nil` check flagged by `govet` (`nilness`) in `control-plane/internal/oast/service.go`.
- Eliminated `jobqueue.WorkerPool` Head-of-Line (HoL) subnet blocking via non-blocking min-heap cooldown offloading and separated `WireSession` IP lookups from socket write locks.
- Eliminated hardcoded `target_port: 8080` fallback across WebLogic/Client DAG playbooks (`playbook_001..018`, `playbook_051..052`) by templating `{{scope.target_port}}`, inheriting scope host/port/prefix in `playbook.bindNodeParams`, and forwarding `target_port` losslessly through `rico_playbook_run`.

---

## [3.0.0-alpha] — Architecture Transformation Milestones

### Core Platform Foundations
- **Go Control Plane (`control-plane/`):** Implemented deterministic 10-state validation FSM, priority job queue, per-subnet token-bucket rate limiter, Master/Slave mTLS gRPC clustering, and unified `rico` operator CLI.
- **Pure C11 Ephemeral Runner (`runner/`):** Built zero-dependency C11 runner with bounded bump-pointer memory arenas (`memory_arena_t`), cross-platform Linux/Windows HAL (`prctl`, Win32 Job Objects, `explicit_bzero` / `SecureZeroMemory`), and dual-stage Ed25519 + NIC + CRL fail-closed scope verification.
- **Wire Protocol v3:** Implemented binary-framed transport with mutual X25519 + Ed25519 handshakes, RFC 8439 ChaCha20-Poly1305 AEAD, AAD header binding, RFC 6479 sliding-window anti-replay, and RFC 6455 WebSocket reverse tunneling.
- **PostgreSQL Port `5099` & WORM Evidence Ledger:** Enforced mandatory Port `5099` isolation across all DB adapters and migrations, SHA-256 hash-chained append-only audit ledger, S3/MinIO WORM object vault, and RFC 6962 offline Merkle proof verification.
- **Memory Safety & CI/CD Gates:** Added GitHub Actions pipelines for Go race tests & `golangci-lint`, GCC/Clang ASan + UBSan, Valgrind 0-byte leak gate, `cppcheck` & `clang-tidy`, libFuzzer protocol fuzzing (`>= 1M` iterations), and Python `ruff` + `bandit` + `pytest`.
