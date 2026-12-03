# Ric0 Native Go Model Context Protocol (MCP) Server Architecture

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Protocol Specification:** Model Context Protocol (MCP) `2024-11-05` / JSON-RPC 2.0  
> **Transports:** Standard I/O (`stdio`), Streamable HTTP/SSE (`http`), or `both`, with mutex serialization and bounded buffers  
> **Compliance:** Strict adherence to [`GEMINI.md`](../../GEMINI.md) (Fail-Closed Scope, Port `5099`, Zero Residue)

---

## 1. Overview & Design

The **Native Go MCP Server** (`bin/rico-mcp` / `rico mcp serve`) exposes Ric0 as a standardized, deterministic security validation and forensic ledger engine for external AI coding and security agents (Claude Code, Gemini CLI, Antigravity, Cursor, Windsurf).

Responsibility boundary:

1. **External LLM Agent:** Performs target analysis, campaign planning, OpenAPI inspection, regression comparison, and remediation reasoning.
2. **Ric0 MCP Server:** Enforces non-bypassable deterministic guardrails:
   - **Fail-Closed Scope Gatekeeper:** Rejects unauthorized targets, expired tokens, revoked tokens (CRL), and forbidden ports (including PostgreSQL `5432`).
   - **Cryptographic Ed25519 Intent Verification:** Validates time-bounded signed authorization tokens before execution.
   - **Zero-Residue In-Memory Execution:** Runs compiled pure C11 probes (`1,191` probes across 11 runner catalogs) via `bin/rico-runner` inside bounded memory arenas (`memory_arena_t`).
   - **WORM Forensic Evidence Ledger:** Records SHA-256 artifact digests and Ed25519-attested ledger blocks with RFC 6962 Merkle proofs on PostgreSQL Port `5099`.

---

## 2. Protocol Surface (`60` Tools · `10` Resources · `8` Prompts)

### A. 60 Native MCP Tools

#### Workspace, Target & Scope Governance (13 tools)
- `rico_workspace_list`: Lists tenant workspaces and isolation boundaries.
- `rico_workspace_create`: Provisions a new workspace boundary.
- `rico_target_discover`: Read-only host reconnaissance (OS, architecture, privileges, network interfaces, security posture).
- `rico_target_upsert`: Registers or updates an authorized target definition.
- `rico_target_list`: Lists registered targets within a workspace.
- `rico_discover_endpoints`: Enumerates live HTTP/API endpoints and route prefixes on an authorized target.
- `rico_openapi_inspect`: Parses OpenAPI/Swagger specifications to map API routes, methods, and parameters for AppSec validation.
- `rico_scope_validate`: Validates target IP/CIDR and port against active fail-closed scopes.
- `rico_scope_generate_token`: Issues an Ed25519 cryptographically signed execution intent token bound to target, plugin, and TTL.
- `rico_scope_inspect`: Inspects active allowlists, prohibited ports, and scope boundaries.
- `rico_scope_list`: Lists registered authorization scopes.
- `rico_scope_revoke_token`: Immediately revokes a scope authorization token by `task_id` (killswitch) in PostgreSQL.
- `rico_scope_revocations_list`: Lists recently revoked scope task tokens from the active CRL.

#### Plugin Catalog & Playbooks (8 tools)
- `rico_plugin_catalog`: Lists and searches the `1,192`-manifest validation plugin catalog by MITRE tactic, technique, OS, or family.
- `rico_plugin_info`: Retrieves full YAML manifest details, safety axioms, parameters, and privilege requirements.
- `rico_plugin_validate`: Audits plugin manifests and contracts against Schema v3.x and zero-residue rules.
- `rico_recommend_probes`: Recommends candidate native C11 probes based on target OS, privilege level, and tactic.
- `rico_playbook_list`: Lists the `52` declarative multi-stage DAG validation playbooks under `playbooks/`.
- `rico_playbook_info`: Returns full DAG topology, node dependencies, and scope requirements for a playbook.
- `rico_playbook_validate`: Validates a DAG playbook definition for acyclicity, valid plugin IDs, and schema compliance.
- `rico_playbook_run`: Executes an authorized DAG validation playbook end-to-end with cleanup guarantees.

#### Execution, Runs, Workflows & Campaigns (12 tools)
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

#### B2B SaaS Validation & SPA Crawl (8 tools)
- `rico_dom_crawl`: Runs an authenticated SPA BFS crawler via the Control-Plane DOM sidecar to discover same-origin pages, XHR/Fetch/GraphQL routes, security header posture, and client-side findings.
- `rico_saas_authz_diff`: Executes multi-tenant and multi-role Response-Diff Authorization verification over TLS/HTTP2 with JSON structural similarity, canary leak detection, header override checks, and false-positive guards.
- `rico_saas_crud_isolation`: Executes stateful zero-residue multi-tenant CRUD isolation checks (`Create as Owner -> Cross-Tenant Read/Update/Delete -> Guaranteed Owner Cleanup`) from explicit plans or auto-planned OpenAPI routes.
- `rico_saas_quota_audit`: Validates concurrent idempotency-key serialization and quota/seat lock enforcement on authenticated SaaS endpoints over TLS/HTTP2.
- `rico_saas_posture_audit`: Validates B2B SaaS security headers, cookie attributes, CORS credential reflection, GraphQL introspection policy, and incoming webhook HMAC signature verification.
- `rico_saas_asvs_report`: Aggregates B2B SaaS validation results into an OWASP ASVS v4.0 / API Security Top 10 evidence dossier with deterministic CI/CD release gate verdict (JSON or Markdown).
- `rico_saas_blueprint_generate`: Discovers target endpoints (OpenAPI/Swagger + optional SPA crawler routes) and synthesizes a target-specific, schema-validated B2B SaaS validation blueprint.
- `rico_saas_blueprint_run`: Discovers (when blueprint is omitted) and executes a complete live B2B SaaS validation suite (`AuthzDiff + Stateful CRUD + Quota/Idempotency + Posture`) returning an OWASP ASVS v4.0 + CI/CD Gate report.

#### WORM Evidence & Audit Ledger (6 tools)
- `rico_evidence_list`: Lists forensic evidence artifacts and SHA-256 digests from PostgreSQL Port `5099`.
- `rico_evidence_verify`: Verifies SHA-256 integrity and WORM immutability for an artifact or run.
- `rico_evidence_export`: Exports evidence bundles for external review.
- `rico_evidence_dossier`: Generates a self-contained cryptographic audit dossier with RFC 6962 Merkle proofs.
- `rico_ledger_read`: Reads sequential blocks from the append-only WORM audit ledger.
- `rico_ledger_verify`: Verifies end-to-end SHA-256 hash chain continuity across the WORM audit ledger.

#### Closed-Loop Detection & OAST Callbacks (8 tools)
- `rico_detection_providers`: Lists configured SIEM/EDR providers (Wazuh, CrowdStrike Falcon, Microsoft Defender, Splunk).
- `rico_detection_correlate`: Correlates executed probe telemetry against SIEM/EDR alerts to compute Closed-Loop Detection Telemetry (CLDT) verdicts.
- `rico_detection_history`: Queries historical detection correlation records.
- `rico_oast_status`: Checks Out-of-Band Application Security Testing (OAST) HTTP/DNS/SMTP listener status.
- `rico_oast_listener_start`: Starts scoped OAST listeners for blind SSRF/XXE/RCE canary verification.
- `rico_oast_listener_stop`: Gracefully shuts down active OAST listeners.
- `rico_oast_register`: Registers a time-bounded OAST correlation nonce bound to a run.
- `rico_oast_interactions`: Retrieves captured out-of-band callback interactions for a nonce or run.

#### Platform & Cluster Diagnostics (5 tools)
- `rico_runner_status`: Inspects ephemeral C11 runner readiness, crypto self-test state, and HAL capabilities.
- `rico_db_status`: Verifies PostgreSQL Port `5099` connectivity, schema migration version, and row counts.
- `rico_skills_list`: Lists available AI skill modules under `skills/`.
- `rico_server_status`: Reports MCP server health, Control Plane linkage, database status, and WORM readiness.
- `rico_cluster_status`: Queries the Master Control Plane gRPC mTLS cluster for connected regional slaves and heartbeats.

---

### B. 10 MCP Resources

| Resource URI | Description |
| :--- | :--- |
| `rico://rules/gemini` | Binding engineering principles and safety constraints from [`GEMINI.md`](../../GEMINI.md) |
| `rico://skills/security-operator` | Purple-team operator workflow specification (`skills/rric00-security-operator/SKILL.md`) |
| `rico://skills/plugin-developer` | Native C11 probe authoring contract (`skills/rric00-plugin-developer/SKILL.md`) |
| `rico://skills/claude-red-bridge` | 4 Safety Axioms offensive-to-validation translation rules (`skills/rric00-claude-red-bridge/SKILL.md`) |
| `rico://plugins/catalog` | Dynamic summary of the compiled native C11 plugin catalog |
| `rico://scope/active` | Active fail-closed scope policies, CIDR ranges, and prohibited port constraints |
| `rico://playbooks` | Index of the 52 declarative DAG validation playbooks |
| `rico://oast/interactions/{run_id}` | Recorded OAST out-of-band callback telemetry for a specific run |
| `rico://ledger/latest` | Latest verified blocks from the WORM audit ledger |
| `rico://detection/providers` | Active SIEM/EDR detection provider definitions and readiness |

---

### C. 8 MCP Prompts

1. `security_posture_validation` — Step-by-step purple-team workflow (scope -> discover -> recommend -> execute -> verify evidence).
2. `author_c_probe` — Guides authoring a deterministic pure C11 probe conforming to `rico_probe_v4.h` and Schema v3.1.
3. `recommend_probes` — Evaluates target OS and privilege boundaries to select candidate atomic probes.
4. `correlate_siem_detection` — Correlates executed probe evidence against SIEM/EDR telemetry.
5. `playbook_dag_orchestration` — Orchestrates an authorized multi-stage DAG playbook against a target.
6. `campaign_regression_audit` — Compares baseline and current campaigns to report security posture drift.
7. `appsec_openapi_validation` — Maps an OpenAPI specification to calibrated AppSec probes using `target_path` / `api_prefix`.
8. `author_dag_playbook` — Guides authoring a new declarative YAML DAG validation playbook.

---

## 3. Client Integration Guide

Replace `/path/to/Ric0` with your local clone path after running `make all`.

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
