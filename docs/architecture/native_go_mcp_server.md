# Ric0 Native Go Model Context Protocol (MCP) Server Architecture

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Protocol Specification:** Model Context Protocol (MCP) `2024-11-05` / JSON-RPC 2.0  
> **Transports:** Standard I/O (`stdio`), Streamable HTTP/SSE (`http`), or `both`, with mutex serialization and bounded buffers  
> **Compliance:** Strict adherence to [`GEMINI.md`](../../GEMINI.md) (Fail-Closed Scope, Port `5099`, Zero Residue)

---

## 1. Overview & Design

The **Native Go MCP Server** (`bin/rico-mcp` / `rico mcp serve`) exposes Ric0 as a standardized, deterministic security validation, governance, and forensic ledger engine for external AI coding and security agents (Claude Code, Gemini CLI, Antigravity, Cursor, Windsurf).

Responsibility boundary:

1. **External LLM Agent:** Performs target analysis, campaign planning, OpenAPI inspection, B2B SaaS multi-tenant auditing, drift triage, and remediation reasoning.
2. **Ric0 MCP Server:** Enforces non-bypassable deterministic guardrails:
   - **Fail-Closed Scope Gatekeeper:** Rejects unauthorized targets, expired tokens, revoked tokens (CRL), and forbidden ports (including PostgreSQL `5432`).
   - **Cryptographic Ed25519 Intent Verification & Credential Vault:** Validates time-bounded signed authorization tokens before execution and encrypts stored HTTP auth profiles and alert webhook secrets at rest with ChaCha20-Poly1305 (`internal/store/crypto_vault.go`, PostgreSQL Port `5099` Migration `016`).
   - **Zero-Residue In-Memory Execution:** Runs compiled pure C11 probes (`1,191` probes across 11 runner catalogs) via `bin/rico-runner` inside bounded memory arenas (`memory_arena_t`).
   - **WORM Forensic Evidence Ledger:** Records SHA-256 artifact digests and Ed25519-attested ledger blocks with RFC 6962 Merkle proofs on PostgreSQL Port `5099`.

---

## 2. Protocol Surface (`101` Tools · `37` Resources · `24` Prompts)

### A. 101 Native MCP Tools

#### Workspace, Target, Scope & RBAC Governance (`21` tools)
- `rico_workspace_list`: Lists tenant workspaces and isolation boundaries from PostgreSQL (Port `5099`).
- `rico_workspace_create`: Provisions a new multi-tenant workspace boundary.
- `rico_workspace_summary`: Summarizes workspace governance posture (scope policies, encrypted auth profiles, SaaS audit sessions, schedules, webhooks, and Port `5099` DB status).
- `rico_target_discover`: Read-only host reconnaissance (OS, architecture, privileges, network interfaces, security posture).
- `rico_target_upsert`: Registers or updates an authorized target definition after fail-closed scope checks.
- `rico_target_list`: Lists registered targets within a workspace.
- `rico_discover_endpoints`: Enumerates live HTTP/API endpoints and route prefixes on an authorized target.
- `rico_openapi_inspect`: Parses OpenAPI/Swagger specifications to map API routes, methods, and parameters for AppSec validation.
- `rico_scope_validate`: Validates target IP/CIDR and port against active fail-closed scopes.
- `rico_scope_generate_token`: Issues an Ed25519 cryptographically signed execution intent token bound to target, plugin, and TTL.
- `rico_scope_inspect`: Inspects active allowlists, prohibited ports, and scope boundaries.
- `rico_scope_list`: Lists registered authorization scopes.
- `rico_scope_policy_upsert`: Creates or updates a persistent fail-closed scope policy (CIDRs, hosts, ports, execution window) in PostgreSQL (Port `5099`).
- `rico_scope_policy_delete`: Deactivates/deletes a scope policy by ID (fail-closed).
- `rico_scope_key_info`: Inspects the active Ed25519 scope signing public key, SHA-256 fingerprint, vault key ID, and policy constraints.
- `rico_scope_revoke_token`: Immediately revokes a scope authorization token by `task_id` (killswitch) in PostgreSQL.
- `rico_scope_revocations_list`: Lists recently revoked scope task tokens from the active CRL.
- `rico_rbac_principal_list`: Lists configured MCP RBAC principals, roles (`viewer`/`operator`/`admin`), workspace bounds, and zone restrictions (never returns raw tokens).
- `rico_rbac_access_check`: Performs a side-effect-free RBAC and scope dry-run check for a tool name, role, target host, and workspace.
- `rico_auth_profile_manage`: Manages encrypted multi-role HTTP auth profiles (`create`/`list`/`delete`) using ChaCha20-Poly1305 encryption-at-rest (never returns plaintext credentials).
- `rico_auth_profile_test`: Tests a stored encrypted auth profile against an in-scope HTTP endpoint with a single safe `GET`/`HEAD` probe.

#### Plugin Catalog & DAG Playbooks (`8` tools)
- `rico_plugin_catalog`: Lists and searches the `1,192`-manifest validation plugin catalog by MITRE tactic, technique, OS, or family.
- `rico_plugin_info`: Retrieves full YAML manifest details, safety axioms, parameters, and privilege requirements.
- `rico_plugin_validate`: Audits plugin manifests and contracts against Schema v3.x and zero-residue rules.
- `rico_recommend_probes`: Recommends candidate native C11 probes based on target OS, privilege level, and tactic.
- `rico_playbook_list`: Lists the `52` declarative multi-stage DAG validation playbooks under `playbooks/`.
- `rico_playbook_info`: Returns full DAG topology, node dependencies, and scope requirements for a playbook.
- `rico_playbook_validate`: Validates a DAG playbook definition for acyclicity, valid plugin IDs, and schema compliance.
- `rico_playbook_run`: Executes an authorized DAG validation playbook end-to-end with lossless `target_port`/`api_prefix` forwarding and mandatory LIFO rollback.

#### Execution, Runs, Workflows & Campaigns (`12` tools)
- `rico_execute_probe`: Executes a single atomic C11 probe via `bin/rico-runner` with bounded RAM, `target_path`/`api_prefix` forwarding, cleanup verification, and WORM persistence.
- `rico_run_get`: Retrieves full execution telemetry, verdict, evidence hashes, and cleanup status for a run ID.
- `rico_run_list`: Lists historical validation runs with filtering by status, target, or plugin.
- `rico_run_cancel`: Safely cancels an in-flight run and triggers emergency cleanup.
- `rico_campaign_plan`: Synthesizes an ordered multi-probe campaign plan from discovered endpoints or target posture.
- `rico_campaign_create`: Creates a persisted multi-probe purple-team validation campaign.
- `rico_campaign_list`: Lists validation campaigns.
- `rico_campaign_get`: Retrieves detailed status and per-probe results for a campaign.
- `rico_campaign_run`: Executes authorized probes in a campaign with scope gating and zero-residue verification.
- `rico_campaign_diff`: Compares two campaigns (baseline vs. current) to detect posture regressions or fixed controls.
- `rico_workflow_run`: Executes a multi-step authenticated HTTP/API validation workflow (e.g., pre-flight auth + dependent probe sequence).
- `rico_dom_audit`: Runs runtime DOM security audits via the headless Chrome CDP sidecar (`services/dom-sidecar`).

#### B2B SaaS Validation, Web/API & SPA Audits (`19` tools)
- `rico_dom_crawl`: Runs an authenticated SPA BFS crawler via the Control-Plane DOM sidecar to discover same-origin pages, XHR/Fetch/GraphQL routes, security header posture, and client-side findings.
- `rico_dom_posture_trace`: Inspects client-side web security posture (CSP `script-src`/`frame-ancestors`, external script SRI integrity attributes, and DOM sidecar readiness).
- `rico_saas_authz_diff`: Executes multi-tenant and multi-role Response-Diff Authorization verification over TLS/HTTP2 with JSON structural similarity, canary leak detection, header override checks, and false-positive guards.
- `rico_saas_crud_isolation`: Executes stateful zero-residue multi-tenant CRUD isolation checks (`Create as Owner -> Cross-Tenant Read/Update/Delete -> Guaranteed Owner Cleanup`) from explicit plans or auto-planned OpenAPI routes.
- `rico_saas_quota_audit`: Validates concurrent idempotency-key serialization and quota/seat lock enforcement on authenticated SaaS endpoints over TLS/HTTP2.
- `rico_saas_posture_audit`: Validates B2B SaaS security headers, cookie attributes, CORS credential reflection, GraphQL introspection policy, and incoming webhook HMAC signature verification.
- `rico_saas_asvs_report`: Aggregates B2B SaaS validation results into an OWASP ASVS v4.0 / API Security Top 10 evidence dossier with deterministic CI/CD release gate verdict (JSON or Markdown).
- `rico_saas_blueprint_generate`: Discovers target endpoints (OpenAPI/Swagger + optional SPA crawler routes) and synthesizes a target-specific, schema-validated B2B SaaS validation blueprint.
- `rico_saas_blueprint_run`: Discovers (when blueprint is omitted) and executes a complete live B2B SaaS validation suite (`AuthzDiff + Stateful CRUD + Quota/Idempotency + Posture`) returning an OWASP ASVS v4.0 + CI/CD Gate report.
- `rico_saas_tenant_matrix_audit`: Audits `N×N` cross-tenant isolation across stored encrypted auth profiles and tenant-owned resource paths, verifying `401`/`403` enforcement and persisting a SaaS audit session.
- `rico_saas_webhook_egress_audit`: Audits outbound webhook configuration hygiene (TLS enforcement, private/metadata IP egress rejection, and HMAC signature header requirements).
- `rico_saas_sso_oidc_audit`: Read-only audit of OIDC/SSO discovery metadata (`/.well-known/openid-configuration`) checking HTTPS issuer, PKCE `S256` support, signing algorithms, and JWKS TLS.
- `rico_saas_idempotency_audit`: Verifies API idempotency and rate-limit enforcement using a bounded set (`<= 5`) of safe requests sharing an `Idempotency-Key` header.
- `rico_saas_invite_flow_audit`: Audits tenant invitation endpoints for unauthenticated rejection (`401`/`403`), invalid-token handling (`400`/`404`/`422`), and zero sensitive leakage.
- `rico_saas_audit_diff`: Compares two persisted B2B SaaS audit sessions (baseline vs. current) to report quantitative posture deltas, regressions, and resolved checks.
- `rico_openapi_synthesize`: Parses an OpenAPI/Swagger 3.x specification offline and synthesizes schema-compliant request templates, parameter contracts, and recommended AppSec probes.
- `rico_openapi_multipart_audit`: Validates `multipart/form-data` upload controls (unauthenticated rejection, disallowed `Content-Type`/extension handling, `415`/`400`/`413` responses) using a benign 24-byte `text/plain` canary.
- `rico_graphql_audit`: Audits a GraphQL endpoint's defensive posture (`__schema` introspection restriction and authorization enforcement).
- `rico_web_cors_csrf_audit`: Audits HTTP security headers (HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`), `Set-Cookie` flags (`HttpOnly`/`Secure`/`SameSite`), and CORS origin reflection policy.

#### Continuous Ops, Drift, Alerting & SARIF (`6` tools)
- `rico_schedule_create`: Creates a recurring validation schedule (`campaign`, `saas_blueprint`, `playbook`, or `api_audit`) with strict 5-field cron validation persisted to PostgreSQL (Port `5099`).
- `rico_schedule_list`: Lists configured recurring validation schedules, enabled status, cron expression, and last run metadata.
- `rico_schedule_toggle`: Enables, pauses, or deletes an existing recurring validation schedule by ID.
- `rico_drift_evaluate`: Sets or evaluates a posture/API drift baseline against a current SaaS audit session or route snapshot, quantifying regressions and improvements.
- `rico_webhook_manage`: Manages HMAC-SHA256 signed alert webhooks (`register`, `list`, `test_sign`, `delete`) with encryption-at-rest and DNS-resolved IP SSRF egress guards.
- `rico_report_sarif_export`: Exports a SaaS audit session or findings payload as a standards-compliant SARIF 2.1.0 JSON report with OWASP ASVS / MITRE ATT&CK metadata for CI/CD gates.

#### WORM Evidence & Audit Ledger (`6` tools)
- `rico_evidence_list`: Lists forensic evidence artifacts and SHA-256 digests from PostgreSQL Port `5099`.
- `rico_evidence_verify`: Verifies SHA-256 integrity and WORM immutability for an artifact or run.
- `rico_evidence_export`: Exports evidence bundles for external review (JSON, Markdown, SARIF).
- `rico_evidence_dossier`: Generates a self-contained cryptographic audit dossier with RFC 6962 Merkle proofs.
- `rico_ledger_read`: Reads sequential blocks from the append-only WORM audit ledger.
- `rico_ledger_verify`: Verifies end-to-end SHA-256 hash chain continuity across the WORM audit ledger.

#### Closed-Loop Detection & OAST Callbacks (`8` tools)
- `rico_detection_providers`: Lists configured SIEM/EDR providers (Wazuh, CrowdStrike Falcon, Microsoft Defender, Splunk).
- `rico_detection_correlate`: Correlates executed probe telemetry against SIEM/EDR alerts to compute Closed-Loop Detection Telemetry (CLDT) verdicts.
- `rico_detection_history`: Queries historical detection correlation records.
- `rico_oast_status`: Checks Out-of-Band Application Security Testing (OAST) HTTP/DNS/SMTP listener status.
- `rico_oast_listener_start`: Starts scoped OAST listeners for blind SSRF/XXE/RCE canary verification.
- `rico_oast_listener_stop`: Gracefully shuts down active OAST listeners.
- `rico_oast_register`: Registers a time-bounded OAST correlation nonce bound to a run.
- `rico_oast_interactions`: Retrieves captured out-of-band callback interactions for a nonce or run.

#### Platform & Cluster Diagnostics (`5` tools)
- `rico_runner_status`: Inspects ephemeral C11 runner readiness, crypto self-test state, and HAL capabilities.
- `rico_db_status`: Verifies PostgreSQL Port `5099` connectivity, schema migration version, and row counts.
- `rico_skills_list`: Lists all `24` AI skill modules registered in `skills/skills.yaml`.
- `rico_server_status`: Reports MCP server health, Control Plane linkage, database status, and WORM readiness.
- `rico_cluster_status`: Queries the Master Control Plane gRPC mTLS cluster for connected regional slaves and heartbeats.

#### Active Pentest, Exploitation, CVE Sync & Reporting (`16` tools)
- `rico_autonomous_pentest`: Executes a unified end-to-end web/API pentest pipeline chaining Auth/TOTP acquisition, OpenAPI/HAR/Active discovery, WAF fingerprinting & adaptive tampering, YAML templates (`152` built-in + synced cache), multi-position fuzzing & SQLi/LFI/SSRF/SSTI/XXE data-read exploits, CDP DOM exploitation, and multi-role Authz diff.
- `rico_template_scan`: Executes Nuclei-compatible HTTP YAML vulnerability/exposure/misconfiguration templates (`152` embedded templates + auto-loaded `~/.rric00/templates/cache` + custom directories/inline YAML) with `cookie-reuse`, `batteringram`/`pitchfork`/`clusterbomb` payload modes, extended DSL, regex/JSON/kval extractors, and live `OASTBroker` correlation.
- `rico_template_sync`: Loads, validates, saves, and searches external Nuclei-compatible CVE/HTTP YAML templates (`sync_remote` via Git/HTTPS archive, `sync_local`, `save_inline`, `search`, `status`) inside the persistent `~/.rric00/templates/cache` catalog automatically consumed by `rico_template_scan` and `rico_autonomous_pentest`.
- `rico_active_fuzz_audit`: Executes calibrated multi-vector differential payload mutations (`sqli_diff`, `xss_reflection`, `ssti_eval`, `path_traversal`, `open_redirect`, `cmd_timing`) across HTTP query/JSON/form/multipart surfaces with adaptive WAF evasion, `DegradationGuard`, and PoC generation.
- `rico_exploit_verify`: Executes active exploitation and data-read proof verification (`sqli_extract`, `lfi_read` `/etc/passwd`, `ssrf_fetch` metadata/OAST, `ssti_rce_proof`, `xxe_read`).
- `rico_dom_exploit`: Executes active Headless Chrome CDP client-side exploitation via `services/dom-sidecar` (`/v1/exploit/dom`): query/hash DOM XSS execution proof, live Prototype Pollution, cross-origin `postMessage`, CSWSH, and write->reload Stored XSS.
- `rico_waf_fingerprint`: Actively fingerprints target WAF/CDN protections (Cloudflare, AWS WAF, ModSecurity, Akamai, Imperva, F5 ASM, Sucuri) and recommends adaptive payload tamper techniques.
- `rico_auth_session_acquire`: Acquires an authenticated session via interactive Chrome CDP browser login (`services/dom-sidecar`, including RFC 6238 TOTP MFA) or pure-Go OAuth2/OIDC PKCE `S256` / `client_credentials` flow, returning an `AuthProfile` ready for webprobe scans.
- `rico_traffic_import`: Parses HAR 1.2, Postman Collection v2.1, or Burp Suite XML offline into deduplicated API endpoints, redacted replayable workflow steps, CRUD isolation plans, passive tech/WAF fingerprints, and recommended C11 probes.
- `rico_response_diff_audit`: Performs baseline-calibrated differential API error-hygiene and schema-boundary validation (CWE-209 disclosure and unhandled 5xx crashes) with fail-closed `404`/`429` handling and `DegradationGuard`.
- `rico_finding_retest`: Re-tests previously confirmed findings against an authorized target from explicit `cases`, `autonomous_report` JSON, or `report_file` to verify remediation (`FIXED` vs `STILL_VULNERABLE`) with strict scope, `404`/`429` calibration, custom/strict TLS options, and exact fix-rate calculation.
- `rico_poc_generate`: Generates a credential-redacted HTTP request/response wire transcript, POSIX shell-safe `curl` PoC, CWE ID, CVSS v4.0 vector/score, and remediation guidance for a confirmed finding.
- `rico_finding_recommend_chain`: Deterministically maps confirmed validation verdicts, passive stack fingerprints, and discovered API categories to prioritized follow-up Ric0 C11 probes, MCP tools, and DAG playbooks.
- `rico_perm_graph_analyze`: Analyzes Active Directory, Kubernetes, and Cloud IAM permission graphs (or raw Ric0 AD/K8s/Cloud `probe_results`) offline to compute shortest escalation paths, rank minimum-cut remediation choke points, and export a Mermaid flowchart.
- `rico_report_export`: Renders an `AutonomousScanReport` JSON object or `report_file` into a self-contained Executive HTML report (CVSS v4.0 chart, escaped cURL PoCs, Merkle/SHA-256 badge), SARIF 2.1.0, or canonical JSON, optionally writing to `output_path`.
- `rico_sdlc_export`: Exports severity-filtered findings from an `AutonomousScanReport` to Jira REST API v3, GitHub Issues, or Linear GraphQL (supports `dry_run` payload generation and live API delivery).

---

### B. 37 MCP Resources

#### Core Platform & Governance Resources (`12` URIs)

| Resource URI | Description |
| :--- | :--- |
| `rico://rules/gemini` | Binding engineering principles and safety constraints from [`GEMINI.md`](../../GEMINI.md) |
| `rico://plugins/catalog` | Dynamic summary of the compiled native C11 plugin catalog (`1,191` probes) |
| `rico://scope/active` | Active fail-closed scope policies, CIDR ranges, and prohibited port constraints |
| `rico://playbooks` | Index of the `52` declarative DAG validation playbooks |
| `rico://oast/interactions/{run_id}` | Recorded OAST out-of-band callback telemetry for a specific run |
| `rico://ledger/latest` | Latest verified blocks from the WORM audit ledger |
| `rico://detection/providers` | Active SIEM/EDR detection provider definitions and readiness |
| `rico://auth-profiles` | Encrypted multi-role HTTP auth profile metadata (never exposes secrets) |
| `rico://schedules` | Configured continuous validation schedules |
| `rico://drift/latest` | Registered posture and API drift baselines |
| `rico://workspaces/{id}/summary` | Dynamic workspace governance summary |
| `rico://rbac/matrix` | MCP tool RBAC role matrix (`viewer` / `operator` / `admin`) |

#### AI Skill Resources (`25` URIs: `24` Static Skill URIs + `1` Dynamic Loader)
- Core skills (`8`): `rico://skills/security-operator`, `rico://skills/plugin-developer`, `rico://skills/claude-red-bridge`, `rico://skills/playbook-architect`, `rico://skills/appsec-api-validator`, `rico://skills/detection-engineer`, `rico://skills/ad-cloud-k8s-validator`, `rico://skills/forensic-auditor`.
- Domain & SaaS governance skills (`16`): `rico://skills/saas-multitenant-auditor`, `rico://skills/rbac-scope-governor`, `rico://skills/openapi-api-tester`, `rico://skills/graphql-grpc-validator`, `rico://skills/oauth-oidc-sso-auditor`, `rico://skills/dom-spa-pentester`, `rico://skills/oast-ssrf-validator`, `rico://skills/business-logic-race-auditor`, `rico://skills/upload-multipart-auditor`, `rico://skills/asvs-compliance-auditor`, `rico://skills/continuous-drift-operator`, `rico://skills/cicd-pipeline-validator`, `rico://skills/network-protocol-validator`, `rico://skills/weblogic-enterprise-validator`, `rico://skills/cluster-ops-engineer`, `rico://skills/executive-sarif-reporter`.
- Dynamic skill loader (`1`): `rico://skills/{name}`.

---

### C. 24 MCP Prompts

1. `security_posture_validation` — Step-by-step purple-team workflow (scope -> discover -> recommend -> execute -> verify evidence).
2. `author_c_probe` — Guides authoring a deterministic pure C11 probe conforming to `rico_probe_v4.h` and Schema v3.1.
3. `recommend_probes` — Evaluates target OS and privilege boundaries to select candidate atomic probes.
4. `correlate_siem_detection` — Correlates executed probe evidence against SIEM/EDR telemetry.
5. `playbook_dag_orchestration` — Orchestrates an authorized multi-stage DAG playbook against a target.
6. `campaign_regression_audit` — Compares baseline and current campaigns to report security posture drift.
7. `appsec_openapi_validation` — Maps an OpenAPI specification to calibrated AppSec probes using `target_path` / `api_prefix`.
8. `author_dag_playbook` — Guides authoring a new declarative YAML DAG validation playbook.
9. `saas_multitenant_isolation_audit` — Context-aware B2B SaaS multi-tenant workflow (`auth_profiles` -> `N×N` tenant matrix -> CRUD isolation -> ASVS report).
10. `saas_sso_oidc_security_review` — Audits OIDC/SSO discovery metadata, PKCE `S256`, signing algorithms, and HTTPS JWKS.
11. `saas_idempotency_and_quota_audit` — Verifies API quota enforcement and bounded `Idempotency-Key` handling.
12. `saas_invite_and_rbac_escalation` — Validates tenant invitation flows and RBAC role boundaries across stored auth profiles.
13. `saas_webhook_egress_governance` — Validates outbound webhook URL filtering, TLS enforcement, and HMAC signature hygiene.
14. `scope_rbac_governance_audit` — Inspects Ed25519 scope keys, active scope policies, CRL revocations, and MCP RBAC principal boundaries.
15. `openapi_synthesis_and_multipart_audit` — Synthesizes OpenAPI 3.x request contracts and validates multipart file upload enforcement (`415`/`413`/`400`).
16. `graphql_security_assessment` — Audits GraphQL introspection restrictions, authz boundaries, and fail-closed status classification.
17. `web_cors_csrf_headers_audit` — Audits HTTP security headers, cookie flags (`HttpOnly`/`Secure`/`SameSite`), and CORS reflection policy.
18. `spa_dom_posture_audit` — Inspects SPA client-side security posture: authenticated route crawl, CSP `frame-ancestors`, and external script SRI.
19. `auth_profile_onboarding_and_test` — Onboards encrypted multi-role/multi-tenant HTTP auth profiles and verifies live authentication.
20. `continuous_validation_schedule_setup` — Configures recurring validation schedules, drift baselines, and HMAC-SHA256 alert webhooks.
21. `posture_drift_triage` — Evaluates API route or SaaS posture drift against a saved baseline and triages regressions.
22. `cicd_sarif_security_gate` — Runs calibrated API/SaaS validation and exports a SARIF 2.1.0 report for CI/CD release gating.
23. `zero_residue_forensic_certification` — Verifies WORM audit ledger hash chain, Ed25519 Merkle dossiers, and zero-residue guarantees on PostgreSQL Port `5099`.
24. `full_b2b_saas_validation_engagement` — End-to-end B2B SaaS validation orchestration (`Scope -> Discovery -> Auth Profiles -> Multi-Tenant/API/DOM/SSO -> ASVS & SARIF`).

---

## 3. Client Integration Guide

Replace `/path/to/Ric0` with your local clone path after running `make all` (or run `./bin/rico doctor --mcp-config` to print a ready-to-copy JSON block automatically).

### Claude Code CLI / Claude Desktop
Add to `~/.claude/claude_desktop_config.json` or project `.mcp.json`:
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

### Google Antigravity / Gemini CLI (`agy`)
```bash
agy mcp add rico -- /path/to/Ric0/bin/rico-mcp
```

### Cursor / Windsurf
In **Settings → Features → MCP Servers**:
- **Name:** `rico`
- **Type:** `command`
- **Command:** `/path/to/Ric0/bin/rico-mcp`
