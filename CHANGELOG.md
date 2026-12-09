# Changelog

All notable changes to **Ric0** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all reported metrics strictly adhere to [`GEMINI.md`](GEMINI.md) engineering honesty standards.

---

## [4.1.2] — Webprobe Flow/OAST Calibration, AuthProfile Hydration & Runner Alias Parity

### Fixed
- **Nuclei `flow:` & `internal: true` Anti-FP Hardening (`control-plane/internal/webprobe/template_engine.go`)**: Added `Internal` support on `TemplateMatcher` / `TemplateExtractor`, `Flow` evaluation (`http(N)` / `request(N)` boolean logic & JS helper guards), and strict `part: interactsh_*` gating (fail-closed without HTTP body fallback when OAST did not fire) so pre-condition gate steps never emit false-positive `TemplateFinding` results.
- **AuthProfile JSON Alias & MCP Profile Hydration (`control-plane/internal/webprobe/auth_profiles.go`, `control-plane/internal/mcp/tools_saas_validation.go`, `control-plane/internal/mcp/tools.go`)**: Added `AuthProfile.UnmarshalJSON` compatibility for stored/MCP fields (`bearer_token`, `token`, `secret_value`, `auth_type`, `header_name`, `role_label`, `tenant_label`) and `hydrateAuthProfiles` so `rico_saas_authz_diff` and `rico_saas_crud_isolation` can run directly with `profile_names` from encrypted stored profiles or inline profiles.
- **C11 Runner Probe Alias Parity (`runner/src/probe_engine.c`)**: Added MITRE `plugin.yaml` <-> `probe.c` alias mappings and numbered domain-family resolution (`plugin-<family>-<NNN>-<variant>`) in `probe_engine_find` while keeping fail-closed `NULL` behavior for unknown plugins.

---

## [4.1.1] — Nuclei YAML Compatibility, Static Analysis & CI Hardening

### Fixed
- **Nuclei YAML Template Compatibility (`template_engine.go`, `template_sync.go`):** Added flexible `UnmarshalYAML` decoders across `TemplateInfo`, `TemplateMatcher`, `TemplateExtractor`, and `TemplateRequestStep` to accept comma-separated `tags` strings, `metadata.tags`, `classification.cwe-id`, scalar/sequence `author`/`path`/`raw`/`words`/`regex`/`dsl`/`kval`/`json`/`status`, and Nuclei `kval` header underscore normalization.
- **`golangci-lint` & Security Gates:** Resolved `gosec` `G301`/`G306`/`G402`/`G505`/`G115` issues across `checkpoint.go`, `template_sync.go`, `traffic_proxy.go`, `ws_audit.go`, `race_h2.go`, and `cmd/rico/db.go`; removed unused helpers in `surface_model.go` and `template_engine.go`; fixed `ineffassign` in `ws_audit.go`; migrated gRPC reflection in `grpc_audit.go` from deprecated `grpc_reflection_v1alpha` to `grpc_reflection_v1` (`SA1019`).
- **CI Subprocess E2E Portability:** Updated `TestMCPBinarySubprocess_AutonomousPentestAndTemplates` to build `rico-mcp` in a temporary directory if `bin/rico-mcp` is not pre-built, and updated `.github/workflows/go_control_plane.yml` to build `../bin/rico-mcp`.

---

## [4.1.0] — Autonomous Web/API Pentest Maturity, Modern Protocols & C11 HTTP Stack

### Added
- **Unified Attack Surface & Orchestration (`webprobe.TargetSurfaceModel`):** Unified OpenAPI 3.x, HAR/Postman/Burp imports, Active Discovery, Chrome CDP SPA crawling (`/crawl`), and seed paths into `ExecuteAutonomousScan` with bounded worker pools, token-bucket rate limiting, and live `OASTBroker` DNS/HTTP callback correlation (`oast.Service`).
- **Modern Protocol & Vulnerability Engines:** Added HTTP/2 HPACK single-packet race condition testing (`race_h2.go`), raw-socket CL.TE/TE.CL/H2.CL/H2.TE desync & cache poisoning/deception (`desync_cache.go`), deep GraphQL introspection/field-suggestion/DoS/AuthZ auditing (`graphql_deep.go`), RFC 6455 WebSocket fuzzer & CSWSH replay (`ws_audit.go`), gRPC Server Reflection & metadata AuthZ testing (`grpc_audit.go`), mid-scan 401/login session recovery (`DoRequestWithRecovery`), and JWT/OAuth2/OIDC attack validation (`jwt_oauth_suite.go`).
- **HTTPS MITM Passive Proxy & Real Chrome CDP SPA Crawler:** Added ECDSA P-256 dynamic CA/leaf TLS interception with WebSocket capture (`rico proxy init-ca` / `start`) and upgraded `services/dom-sidecar` `/crawl` with real CDP `Network.requestWillBeSent`, Shadow DOM/iframe traversal, interactive discovery, and source-map chunk extraction.
- **Expanded Embedded YAML Catalog (`152` Templates) & Automatic CVE Sync (`rico_template_sync`):** Added `modern_ai_cloud_api.yaml` (`36` AI/LLM, vector DB, CI/CD, cloud, and proxy checks), Nuclei `cookie-reuse` / `batteringram` / `pitchfork` / `clusterbomb` / extended DSL (`duration`, `regex`, `base64`, `sha256`), `rico templates sync/list`, and the `rico_template_sync` MCP tool with automatic cached CVE loading in `rico_template_scan` and `ExecuteTemplateScan`.
- **Native Go MCP Server (`101` Tools · `37` Resources · `24` Prompts):** Added `rico_template_sync`, `rico_report_export` (HTML/SARIF/JSON), and `rico_sdlc_export` (Jira/GitHub/Linear), and extended `rico_finding_retest` to ingest `AutonomousScanReport` JSON directly.
- **Checkpoints, Master/Slave Web Sharding & CI Benchmark Gates:** Added PostgreSQL `:5099` Migration `017` (`scan_checkpoints`) + `ScanCheckpointRepository`, `FileCheckpointStore` (`--resume`), FNV target sharding across regional mTLS Slaves (`mcp-autonomous-scan`, `RunDistributedAutonomousScan`), and `EvaluateBenchmarkKPI` Precision/Recall/FP CI gates.
- **Pure C11 HTTP Codec & Anti-FP Hardening:** Added pure-C11 zero-dependency HTTP/2 ALPN (`h2`/`h2c`), HPACK, RFC 9112 chunked, RFC 1951/1952 DEFLATE/gzip inflate, and 3xx credential-stripping redirect handling (`rico_http_codec.c`), plus `NULL`-marker baseline equivalence filtering (`v4_bodies_equivalent`), clean `Host` header formatting, and raw `Cookie:` handling.
- **Executive HTML Reports, SDLC Ticketing & Boundary ADR:** Added `RenderAutonomousScanHTML`, `ExportFindingsToSDLC` (Jira REST v3, GitHub Issues, Linear GraphQL), `rico scan` governance/report flags (`--scope-token`, `--persist-db`, `--format html`, `--export-sdlc`), and `docs/architecture/webprobe_c11_boundary.md`.

### Fixed
- Resolved C11 GCC `-Werror=format-truncation`, Windows MSVC `C4013`/`C4189` and `Makefile.win` linking, and Linux `SIGPIPE` (`exit 141`) in HTTP/2 `GOAWAY` handling.
- Resolved Go `-race` test concurrency races in `checkpoint_benchmark_test.go` and `template_waf_ext_test.go`.
- Calibrated HTTP `404`/`429`/`5xx` fail-closed handling in `saas_security_headers` and stall-corroborated `desync_cache` framing checks after live lab validation.
- Hardened `rico db up` / `findProjectRoot` portability outside git checkouts with automatic `~/.rric00/docker-compose.yml` fallback and `os.Executable()` root traversal.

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
