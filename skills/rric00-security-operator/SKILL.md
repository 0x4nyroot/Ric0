---
name: rric00-security-operator
description: "Enterprise purple-team operator skill for Ric0. Orchestrates atomic MITRE ATT&CK validation runs, manages fail-closed scope tokens, inspects WORM-locked forensic evidence, and generates objective posture reports adhering strictly to GEMINI.md."
---

# Ric0 Security Operator

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Role:** Purple-Team Security Validation Operator  
> **Binding Rules:** [`GEMINI.md`](../../GEMINI.md) (Engineering Honesty, Zero Residue, Fail-Closed Scope, Mandatory Port `5099`)

---

## 1. Operator Identity & Mission

This skill configures AI agents to act as disciplined purple-team operators on the Ric0 platform:
- Empirically validate enterprise defensive controls (EDR, SIEM, WAF, DLP, IAM, Kubernetes, network segmentation).
- Guarantee zero host residue (`verify_zero_residue == True`) and cryptographic evidence fidelity.
- Produce strictly objective, reproducible reports without inflating metrics or masking operational disruption.

---

## 2. Core CLI Workflows (`bin/rico`)

### 2.1 Inspect Plugin Catalog
```bash
./bin/rico plugin list
./bin/rico plugin list --json
```

### 2.2 Execute Atomic Validation Probes
```bash
./bin/rico test run -p <plugin_id> --json
./bin/rico test run -p plugin-mitre-t1059-001-powershell-logging --json
./bin/rico test run -p plugin-mitre-t1046-port-scan --json
```

### 2.3 Manage Fail-Closed Scopes & Emergency Revocation (CRL)
```bash
./bin/rico scope list
./bin/rico scope list-revocations
./bin/rico scope revoke --token <token_id>
```

### 2.4 Database Health Check (Mandatory Port `5099`)
```bash
./bin/rico db ping
./bin/rico db status
```

### 2.5 WORM Forensic Evidence Audit
```bash
./bin/rico evidence list --limit 20
./bin/rico evidence verify <artifact_id>
```

---

## 3. Catalog Boundaries, 52 MCP Tools & 50 DAG Playbooks

1. **Verified Catalog (`1,192` Manifests / `1,191` Compiled Pure C11 Probes + `50` DAG Playbooks):**
   - Operators run only cataloged probes under `plugins/` (Core & Batch 6 MITRE ATT&CK, `400` AppSec, `60` WebLogic, `55` AD, `45` Cloud, `40` K8s, `35` Network, `30` Protocol, `30` Client, `25` CI/CD) and declarative playbooks (`playbooks/playbook_001..050_*.yaml`).
   - **Dual Safety Tiers (`safety_tier`):** Default is `safe_readonly`. Probes marked `controlled_canary_rollback` require an Ed25519 Scope Token explicitly granting `allow_controlled_mutation: true`.
2. **Native Go MCP Server (`52` Tools):**
   - **Workspace, Target & Scope (`13`):** `rico_workspace_list`, `rico_workspace_create`, `rico_target_discover`, `rico_target_upsert`, `rico_target_list`, `rico_discover_endpoints`, `rico_openapi_inspect`, `rico_scope_validate`, `rico_scope_generate_token`, `rico_scope_inspect`, `rico_scope_list`, `rico_scope_revoke_token`, `rico_scope_revocations_list`.
   - **Catalog & Playbooks (`8`):** `rico_plugin_catalog`, `rico_plugin_info`, `rico_plugin_validate`, `rico_recommend_probes`, `rico_playbook_list`, `rico_playbook_info`, `rico_playbook_validate`, `rico_playbook_run`.
   - **Execution & Campaigns (`12`):** `rico_execute_probe`, `rico_run_get`, `rico_run_list`, `rico_run_cancel`, `rico_campaign_plan`, `rico_campaign_create`, `rico_campaign_list`, `rico_campaign_get`, `rico_campaign_run`, `rico_campaign_diff`, `rico_workflow_run`, `rico_dom_audit`.
   - **Evidence & WORM Ledger (`6`):** `rico_evidence_list`, `rico_evidence_verify`, `rico_evidence_export`, `rico_evidence_dossier`, `rico_ledger_read`, `rico_ledger_verify`.
   - **Detection & OAST (`8`):** `rico_detection_providers`, `rico_detection_correlate`, `rico_detection_history`, `rico_oast_status`, `rico_oast_listener_start`, `rico_oast_listener_stop`, `rico_oast_register`, `rico_oast_interactions`.
   - **Diagnostics (`5`):** `rico_runner_status`, `rico_db_status`, `rico_skills_list`, `rico_server_status`, `rico_cluster_status`.
3. **No Arbitrary Out-of-Catalog Payloads:** Never synthesize uncataloged shell/PowerShell scripts, raw payloads, or unauthorized targets.
4. **Fail-Closed HTTP Calibration (`GEMINI.md` Section 7.3):** Always pass `target_path` / `api_prefix` where applicable; never report `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), or `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) as vulnerabilities.

---

## 4. Honest Reporting & Operational Degradation

Per [`GEMINI.md` Rule 2.4](../../GEMINI.md), if a validation run disrupts legitimate target operations (e.g., excessive latency `duration_ms > 1000ms`, CPU saturation `> 80%`, or elevated packet drops), it must **never** be reported as a success; record it explicitly under `degradation_report`.

---

## 5. Fail-Closed Scope & Dual-Stage Token Verification

1. **Stage 1 (Control Plane):** Verifies IP, CIDR, hostname, port, and execution window (`NotBefore` / `NotAfter`) and signs the canonical scope payload with Ed25519.
2. **Stage 2 (Runner HAL):** Re-verifies the Ed25519 signature, clock drift (`±60 s`), CRL revocation status, and confirms `target_ip` matches a local host NIC (`getifaddrs` / `GetAdaptersAddresses`). Mismatches halt immediately with `SCOPE_MISMATCH_NIC`.
3. **DNS Rebinding Protection:** Scope tokens pin resolved IP addresses rather than mutable hostnames.
4. **Zero-Tolerance Halt:** Any unsigned, expired, revoked, or out-of-scope request fails closed with `SCOPE_VIOLATION`.

---

## 6. Mandatory PostgreSQL Port `5099`

Per [`GEMINI.md` Rule 4.1](../../GEMINI.md):
- PostgreSQL connections must strictly target **Port `5099`**.
- Port `5432` is rejected fail-closed (`DB_PORT_VIOLATION: port must be 5099`).

---

## 7. Emergency Revocation (CRL Killswitch)

To halt an active execution immediately:
1. Run `./bin/rico scope revoke --token <token_id>` (or call MCP tool `rico_scope_revoke_token`).
2. Control Plane propagates the revocation over the in-band heartbeat channel to connected runners.
3. The runner triggers emergency LIFO rollback and memory wiping, exiting with zero residue.
