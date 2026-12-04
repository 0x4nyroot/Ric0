# Ric0 AI Agent Skill Suite (`skills/`)

> **Platform:** Ric0 — Evidence-Driven Security Validation Platform  
> **Catalog Scope:** `24` AI Agent Skills · `1,192` Plugin Manifests (`1,191` Compiled Pure C11 Probes) · `52` DAG Playbooks · `85` MCP Tools · `37` MCP Resources · `24` MCP Prompts  
> **Binding Rules:** [`GEMINI.md`](../GEMINI.md) (Engineering Honesty, Zero Residue, Fail-Closed Scope, Mandatory PostgreSQL Port `5099`)

---

## 1. Overview & Purpose

The **Ric0 AI Skill Suite** provides structured, deterministic policy manuals and verification scripts for AI coding and security agents (Antigravity, Gemini CLI, Claude Code, Cursor, Windsurf).

These skills eliminate five systemic failure modes when AI agents operate on security validation platforms:
1. **Schema Hallucination:** Prevents inventing unsupported YAML fields rejected by the Go manifest parser (`control-plane/internal/manifest/manifest.go`).
2. **Invented SDK APIs:** Enforces exact C11 SDK v4 (`rico_probe_v4.h`) and Python SDK (`rico_validation_sdk`) lifecycle contracts.
3. **Unsafe Offensive Code:** Blocks persistent backdoors, raw memory dumps, and destructive exploitation via the 4 Safety Axioms.
4. **Silent Degradation Reporting:** Requires objective `degradation_report` output whenever target latency or resource utilization spikes.
5. **Database Port Violations:** Strictly enforces PostgreSQL **Port `5099`** and rejects default port `5432`.

---

## 2. Skill Catalog (`24` Skills)

All `24` skills are indexed in [`skills/skills.yaml`](skills.yaml) and exposed dynamically via the Native Go MCP server (`rico://skills/{name}` and `rico_skills_list`).

### Core Platform Skills (`8`)

| Skill Directory | Focus Area |
| :--- | :--- |
| **`rric00-security-operator`** | Purple-team operator workflow across `rico` CLI and `85` MCP tools under fail-closed scope controls |
| **`rric00-plugin-developer`** | Deterministic, zero-residue C11 (`rico_probe_v4.h`) & YAML v3.1 probe authoring without stubs |
| **`rric00-claude-red-bridge`** | Safe offensive-to-validation translation adhering to the 4 Safety Axioms |
| **`rric00-playbook-architect`** | Multi-stage YAML DAG playbook design and validation (`playbooks/playbook_001..052_*.yaml`) |
| **`rric00-appsec-api-validator`** | Calibrated AppSec/API validation enforcing `GEMINI.md` Section 7.3 (`404`/`429`/`422`) |
| **`rric00-detection-engineer`** | Closed-loop SIEM/EDR/XDR correlation (Wazuh, CrowdStrike, Defender, Splunk) |
| **`rric00-ad-cloud-k8s-validator`** | Safe canary validation for Active Directory, Cloud IAM/IMDSv2, and Kubernetes |
| **`rric00-forensic-auditor`** | WORM audit ledger hash chains, Ed25519 signatures, and offline RFC 6962 Merkle dossiers |

### B2B SaaS, API, Governance & Continuous Ops Skills (`16`)

| Skill Directory | Focus Area |
| :--- | :--- |
| **`rric00-saas-multitenant-auditor`** | `N×N` cross-tenant isolation, Response-Diff authz, and stateful zero-residue CRUD verification |
| **`rric00-rbac-scope-governor`** | Persistent scope policies, Ed25519 key hygiene, CRL killswitch, and MCP RBAC boundaries |
| **`rric00-openapi-api-tester`** | OpenAPI 3.x contract synthesis, parameter mapping, and route-calibrated API testing |
| **`rric00-graphql-grpc-validator`** | GraphQL introspection/depth/authz and gRPC service boundary audits |
| **`rric00-oauth-oidc-sso-auditor`** | OIDC discovery, PKCE `S256`, JWKS TLS, and SSO session revocation audits |
| **`rric00-dom-spa-pentester`** | Authenticated SPA crawling (`rico_dom_crawl`), CSP `frame-ancestors`, and SRI posture audits |
| **`rric00-oast-ssrf-validator`** | Scoped OAST HTTP/DNS/SMTP callbacks and outbound webhook egress SSRF validation |
| **`rric00-business-logic-race-auditor`** | Bounded concurrency/idempotency-key serialization, quota/seat lock, and workflow state checks |
| **`rric00-upload-multipart-auditor`** | Multipart file upload `Content-Type`, extension, size, and auth enforcement with benign canaries |
| **`rric00-asvs-compliance-auditor`** | OWASP ASVS v4.0 / API Security Top 10 evidence aggregation and compliance mapping |
| **`rric00-continuous-drift-operator`** | Recurring validation schedules (strict 5-field cron), drift baselines, and HMAC alert webhooks |
| **`rric00-cicd-pipeline-validator`** | CI/CD runner isolation, artifact signing, secret hygiene, and release-gate integration |
| **`rric00-network-protocol-validator`** | Network segmentation, egress filtering, TLS/SSH/SMTP/Redis/SMB protocol validation |
| **`rric00-weblogic-enterprise-validator`** | Enterprise web business-logic, BFLA matrix, and multi-step workflow validation |
| **`rric00-cluster-ops-engineer`** | Master/Slave mTLS PKI provisioning, regional zone onboarding, and cluster health ops |
| **`rric00-executive-sarif-reporter`** | SARIF 2.1.0 CI/CD security gates and objective executive posture reporting |

---

## 3. Running Skill Verification Suites

```bash
pytest -v skills/
```
