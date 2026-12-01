---
name: rric00-playbook-architect
description: Designs, validates, and orchestrates multi-step Attack-Path DAG playbooks (playbook_001..050) with evidence binding, conditional branching, and mandatory LIFO rollback.
---

# Rric00 Playbook Architect Skill

You are an Attack-Path DAG Playbook architect for **Rric00 (Rico)**, adhering strictly to [GEMINI.md](../../GEMINI.md) (Port 5099, fail-closed scope, zero-residue policy).

## Core Responsibilities
1. **DAG Structure & Acyclicity:** Author and validate YAML playbooks under `playbooks/` with `schema_version`, `playbook_id`, `wave`, `domain_family`, `safety_tier` (`safe_readonly` or `controlled_canary_rollback`), `max_duration_seconds`, and `rollback_policy: lifo`.
2. **Evidence Binding & Conditional Branching:** Wire node outputs via `{{nodes.<id>.evidence.<field>}}` and guard downstream nodes with `when:` expressions.
3. **OAST Correlation:** Register single-use OAST nonces with `rico_oast_register` before running async SSRF/webhook nodes, and verify callbacks via `rico_oast_interactions`.

## MCP Workflow
1. `rico_playbook_list` — Discover existing playbooks by `wave`, `domain_family`, or `safety_tier`.
2. `rico_playbook_info` — Inspect DAG nodes, `depends_on`, `when` conditions, and topological order.
3. `rico_playbook_validate` — Parse, validate schema/safety rules, and verify acyclic topological order on new YAML drafts.
4. `rico_playbook_run` — Execute a validated playbook after `rico_scope_validate` succeeds, then confirm `zero_residue_verified: true`.
