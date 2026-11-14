# 🛡️ Rric00 Native Go Model Context Protocol (MCP) Server Architecture

> **Platform:** Rric00 (Rico) — Evidence-Driven Security Validation Platform  
> **Protocol Specification:** Model Context Protocol (MCP) 2024-11-05 / JSON-RPC 2.0  
> **Transport:** Standard Input/Output (`stdio`), Streamable HTTP/SSE (`http`), or `both`, with mutex serialization and 16MB bounded buffer  
> **Compliance:** Strict adherence to [`GEMINI.md`](../../GEMINI.md) (Fail-Closed Scope, Port 5099, Zero Residue)

---

## 1. Overview & Paradigm Shift

The **Native Go MCP Server** replaces the legacy offline RL recommender (`recommender/`) with an open, standardized Model Context Protocol gateway. External LLM agents (Claude Code, Gemini CLI, Antigravity, Cursor, Windsurf) connect directly to Rico as the execution, validation, and forensic ledger engine.

Instead of an internal neural network guessing probe trajectories:
1. The **external LLM** provides target evaluation, reasoning, and multi-turn planning.
2. The **Rric00 MCP Server** enforces deterministic guardrails:
   - **Fail-Closed Scope Gatekeeper:** Rejects unapproved targets or forbidden ports (e.g. port 5432).
   - **Cryptographic Ed25519 Intent Verification:** Validates time-bounded signed authorization tokens.
   - **Zero-Residue In-Memory Execution:** Executes native C probes directly via `bin/rico-runner` using bounded memory arenas (`memory_arena_t`).
   - **WORM Forensic Evidence Ledger:** Hashes artifacts with SHA-256 and records them immutably.

---

## 2. Protocol Capabilities

The server exposes 3 primary MCP primitive categories:

### A. 19 Native MCP Tools
- `rico_scope_validate`: Validates target IP/CIDR and port against active fail-closed scopes.
- `rico_scope_generate_token`: Issues an Ed25519 cryptographically signed execution intent token bound to target, plugin, and TTL.
- `rico_scope_inspect`: Inspects active allowlists, prohibited ports (e.g., 5432), and scope boundaries.
- `rico_target_discover`: Read-only host reconnaissance (OS, architecture, privileges, network interfaces, active security posture).
- `rico_recommend_probes`: Evaluates target OS and MITRE tactic to recommend candidate native C probes from the unified catalog.
- `rico_plugin_catalog`: Lists and searches the native C probe catalog and manifests across MITRE ATT&CK tactics.
- `rico_plugin_info`: Retrieves full YAML manifest details, safety axioms, privilege requirements, and schema for a probe.
- `rico_plugin_validate`: Audits plugin manifest v3.0 and source contracts against zero-residue and safety requirements.
- `rico_execute_probe`: Executes a single atomic C probe via ephemeral runner (`bin/rico-runner`) with bounded RAM, cleanup verification, and ledger/WORM persistence.
- `rico_campaign_create`: Plans a multi-probe purple-team validation campaign with ordered MITRE techniques.
- `rico_campaign_run`: Executes sequential authorized probes from a campaign with scope gating and zero-residue verification.
- `rico_evidence_list`: Lists forensic validation runs and evidence hashes from PostgreSQL port 5099.
- `rico_evidence_verify`: Verifies SHA-256 chain integrity and WORM immutable audit log continuity for a run or artifact.
- `rico_detection_correlate`: Queries configured SIEM/EDR providers (Wazuh, CrowdStrike, Defender, Splunk, or explicit simulated mode) to compute Closed-Loop Detection Telemetry (CLDT) and security verdicts.
- `rico_runner_status`: Inspects ephemeral C runner binary readiness, crypto self-test state, and memory/HAL telemetry.
- `rico_db_status`: Inspects PostgreSQL port 5099 connectivity, active schema version, and row counts across validation tables.
- `rico_skills_list`: Lists available AI skill modules and their policy definitions under `skills/`.
- `rico_server_status`: Verifies MCP server health, Master gRPC cluster linkage, database availability, and WORM storage readiness.
- `rico_cluster_status`: Queries the Master Control Plane gRPC mTLS cluster for connected multi-OS slave runners and health heartbeats.

### B. 6 MCP Resources
- `rico://rules/gemini`: Reads project architectural rules and constraints from `GEMINI.md`.
- `rico://skills/security-operator`: Reads the purple-team operator workflow manual (`skills/rric00-security-operator/SKILL.md`).
- `rico://skills/plugin-developer`: Reads the pure C probe developer specification (`skills/rric00-plugin-developer/SKILL.md`).
- `rico://skills/claude-red-bridge`: Reads the 4 Safety Axioms offensive-to-validation translation rules (`skills/rric00-claude-red-bridge/SKILL.md`).
- `rico://plugins/catalog`: Dynamic markdown/JSON summary of the native C MITRE ATT&CK validation catalog.
- `rico://scope/active`: Active fail-closed scope policies, CIDR ranges, and prohibited port constraints.

### C. 4 MCP Prompts
- `security_posture_validation`: Step-by-step purple-team workflow (scope -> discovery -> recommend -> execute -> evidence).
- `author_c_probe`: Guides authoring a deterministic pure C validation probe adhering to `rico_probe.h`.
- `recommend_probes`: Analyzes target OS and privileges to recommend candidate atomic C probes.
- `correlate_siem_detection`: Correlates executed probe evidence artifacts against SIEM/EDR telemetry.

---

## 3. Client Integration Guide

### Claude Code CLI
Add to `~/.claude/claude_desktop_config.json` or project `.mcp.json`:
```json
{
  "mcpServers": {
    "rico": {
      "command": "/home/mehmet/Rric00/bin/rico-mcp",
      "args": []
    }
  }
}
```

### Google Antigravity / Gemini CLI (`agy`)
Run:
```bash
agy mcp add rico -- /home/mehmet/Rric00/bin/rico-mcp
```

### Cursor / Windsurf
In Settings -> Features -> MCP Servers:
- **Name:** `rico`
- **Type:** `command`
- **Command:** `/home/mehmet/Rric00/bin/rico-mcp`
