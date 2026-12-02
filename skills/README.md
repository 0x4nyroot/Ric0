# Ric0 AI Agent Skill Suite (`skills/`)

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Catalog Scope:** `8` AI Agent Skills · `1,192` Plugin Manifests (`1,191` Compiled Pure C11 Probes) · `50` DAG Playbooks · `52` MCP Tools  
> **Binding Rules:** [`GEMINI.md`](../GEMINI.md) (Engineering Honesty, Zero Residue, Fail-Closed Scope, Mandatory PostgreSQL Port `5099`)

---

## 1. Overview & Purpose

The **Ric0 AI Skill Suite** provides structured, deterministic policy manuals and verification scripts for AI coding and security agents (Antigravity, Gemini CLI, Claude Code, Cursor).

These skills eliminate five systemic failure modes when AI agents operate on security validation platforms:
1. **Schema Hallucination:** Prevents inventing unsupported YAML fields rejected by the Go manifest parser (`control-plane/internal/manifest/manifest.go`).
2. **Invented SDK APIs:** Enforces exact C11 SDK v4 (`rico_probe_v4.h`) and Python SDK (`rico_validation_sdk`) lifecycle contracts.
3. **Unsafe Offensive Code:** Blocks persistent backdoors, raw memory dumps, and destructive exploitation via the 4 Safety Axioms.
4. **Silent Degradation Reporting:** Requires objective `degradation_report` output whenever target latency or resource utilization spikes.
5. **Database Port Violations:** Strictly enforces PostgreSQL **Port `5099`** and rejects default port `5432`.

---

## 2. Skill Directory Layout (`8` Skills)

```text
skills/
├── README.md                              # Skill architecture index
├── skills.yaml                            # Multi-engine discovery manifest (schema v1.0)
├── rric00-security-operator/              # Purple-team operator workflow & MCP/CLI execution
├── rric00-plugin-developer/               # Native C11 (SDK v4) & YAML v3.1 probe authoring
├── rric00-claude-red-bridge/              # 4 Safety Axioms offensive-to-validation translation bridge
├── rric00-playbook-architect/             # Declarative DAG playbook authoring & orchestration
├── rric00-appsec-api-validator/           # Calibrated AppSec, OpenAPI & DOM/SPA validation
├── rric00-detection-engineer/             # Closed-loop SIEM/EDR/XDR telemetry correlation
├── rric00-ad-cloud-k8s-validator/         # Safe canary validation for AD, Cloud & Kubernetes
├── rric00-forensic-auditor/               # WORM audit ledger & RFC 6962 Merkle proof auditing
└── tests/                                 # Automated discovery, install & simulation pytest suites
```

---

## 3. Skill Roles

| Skill | Target Persona | Primary Responsibility |
| :--- | :--- | :--- |
| **`rric00-security-operator`** | Purple-Team Operator | Executes authorized probes, campaigns, and DAG playbooks via `rico` CLI and `52` MCP tools under fail-closed scope controls. |
| **`rric00-plugin-developer`** | Probe & SDK Engineer | Authors deterministic, zero-residue C11 probes (`rico_probe_v4.h`, Schema v3.1) with all 5 lifecycle hooks and zero mocked stubs. |
| **`rric00-claude-red-bridge`** | Threat & Validation Researcher | Translates `78` offensive tradecraft techniques into safe, zero-residue validation probes under the 4 Safety Axioms. |
| **`rric00-playbook-architect`** | Validation Architect | Designs and validates multi-stage YAML DAG playbooks (`playbooks/playbook_001..050_*.yaml`). |
| **`rric00-appsec-api-validator`** | AppSec Engineer | Executes OpenAPI-calibrated HTTP/API/GraphQL/gRPC and DOM audits adhering to `GEMINI.md` Section 7.3 fail-closed `404`/`429`/`422` rules. |
| **`rric00-detection-engineer`** | Detection Engineer | Correlates executed probe runs against Wazuh, CrowdStrike Falcon, Microsoft Defender, and Splunk telemetry. |
| **`rric00-ad-cloud-k8s-validator`** | Infrastructure Validator | Runs canary-driven Active Directory, AWS/GCP/Azure, and Kubernetes boundary validations with zero credential dumping. |
| **`rric00-forensic-auditor`** | Security Auditor | Verifies WORM ledger hash chains, Ed25519 signatures, and offline RFC 6962 Merkle dossiers. |

---

## 4. Running Skill Verification Suites

```bash
pytest -v skills/
```
