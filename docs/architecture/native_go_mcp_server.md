# 🛡️ Rric00 Native Go Model Context Protocol (MCP) Server Architecture

> **Platform:** Rric00 (Rico) — Evidence-Driven Security Validation Platform  
> **Protocol Specification:** Model Context Protocol (MCP) 2024-11-05 / JSON-RPC 2.0  
> **Transport:** Standard Input/Output (`stdio`) with mutex serialization and 16MB bounded buffer  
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

### A. 18 Native MCP Tools
- `rico_scope_validate`: Validates target IP/CIDR and port against active scopes.
- `rico_scope_list`: Lists all authorized scope boundaries and validity windows.
- `rico_scope_inspect`: Inspects detailed CIDR, target host, and revocation lists.
- `rico_target_discover`: Read-only host reconnaissance (OS, architecture, privileges, interfaces).
- `rico_probe_recommend`: Evaluates target OS and tactic to query the unified 350+ MITRE C probe catalog.
- `rico_probe_run`: Executes atomic C probes via ephemeral runner with bounded RAM and zero residue.
- `rico_evidence_inspect`: Retrieves raw forensic evidence and SHA-256 digests.
- `rico_residue_verify`: Audits target host for residual files, sockets, or orphaned processes.
- `rico_plugin_list`: Enumerates available C validation probes from the filesystem.
- `rico_plugin_validate`: Validates YAML manifest v3.0 and C source against safety contracts.
- `rico_plugin_catalog`: Searches the 350+ MITRE technique catalog with tactic filters.
- `rico_plugin_info`: Retrieves detailed technique, privilege, and reversibility metadata.
- `rico_campaign_create`: Plans multi-tactic purple-team validation campaigns.
- `rico_campaign_run`: Executes sequential authorized campaigns with live audit logging.
- `rico_campaign_status`: Inspects campaign execution progress and completion status.
- `rico_system_info`: Inspects platform architecture, git commit, and active database port (5099).
- `rico_skills_list`: Enumerates AI skills and their enforced policies.
- `rico_server_status`: Verifies Control Plane health and database connectivity.

### B. MCP Resources
- `rico://scope/active`: Real-time JSON view of active authorized scope boundaries.
- `rico://plugins/catalog`: Complete 350+ MITRE ATT&CK technique catalog.
- `rico://skills/catalog`: AI model skills discovery manifest.
- `rico://evidence/{id}`: Standalone WORM forensic evidence dossiers.

### C. MCP Prompts
- `prompt://rric00-security-operator`: Purple-team operator persona enforcing fail-closed checks.
- `prompt://rric00-plugin-developer`: Guides authoring deterministic 5-phase C validation probes (`rico_probe.h`).
- `prompt://rric00-claude-red-bridge`: Guides conversion of offensive tradecraft into 4 Safety Axioms.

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
