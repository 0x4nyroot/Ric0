# Rric00 — Native C11 Validation Plugin Coverage Matrix

> **Architecture Stage:** Refactor / Production-Readiness Architecture Transformation (per [`GEMINI.md`](../../GEMINI.md))  
> **Plugin Manifests (`plugins/*/*/plugin.yaml`):** `1,192` directories across `13` MITRE ATT&CK tactic directories  
> **Compiled Pure C11 Probes (`runner/src/probe_catalog*`):** `1,191` static C11 probe entries across `11` runner catalogs (legacy `t1082_system_info` is superseded in the compiled catalog by `g_probe_t1082_001`)  
> **DAG Validation Playbooks (`playbooks/`):** `50` declarative multi-stage playbooks

---

## 1. Compiled Pure C11 Runner Catalog Breakdown (`1,191` Probes)

All probes compile directly into the standalone C11 Ephemeral Runner (`bin/rico-runner`) with zero external runtime dependencies, executing inside bounded memory arenas (`memory_arena_t`) and adhering to the 5-phase lifecycle (`pre_check` -> `execute` -> `gather_evidence` -> `cleanup` -> `verify_zero_residue`).

| Runner Catalog File | Domain / Focus Area | Compiled Probes |
| :--- | :--- | :---: |
| [`runner/src/probe_catalog_all.c`](../../runner/src/probe_catalog_all.c) | Core MITRE ATT&CK Enterprise (Linux, Windows HAL, macOS, Network, AD/Kerberos, Cloud/Container) | `374` |
| [`runner/src/probe_catalog_appsec.inc`](../../runner/src/probe_catalog_appsec.inc) | Web, API, WAF, Auth/JWT/OAuth, GraphQL, gRPC, SSRF, Injection, AI/LLM Gateway (`appsec_001..400`) | `400` |
| [`runner/src/probe_catalog_batch6.inc`](../../runner/src/probe_catalog_batch6.inc) | Extended MITRE ATT&CK Enterprise Sub-Techniques (Batch 6 expansion) | `97` |
| [`runner/src/probe_catalog_weblogic.inc`](../../runner/src/probe_catalog_weblogic.inc) | Web Application Business Logic, Workflow State, Race & Payment Guardrails (`weblogic_001..060`) | `60` |
| [`runner/src/probe_catalog_ad.inc`](../../runner/src/probe_catalog_ad.inc) | Active Directory, Kerberos, LDAP, ADCS, GPO & Forest Trust Controls (`ad_001..055`) | `55` |
| [`runner/src/probe_catalog_cloud.inc`](../../runner/src/probe_catalog_cloud.inc) | Cloud IAM, IMDSv2, Storage Policies, Metadata & Serverless Controls (`cloud_001..045`) | `45` |
| [`runner/src/probe_catalog_k8s.inc`](../../runner/src/probe_catalog_k8s.inc) | Kubernetes API, RBAC, Pod Security, ServiceAccount & Admission Controls (`k8s_001..040`) | `40` |
| [`runner/src/probe_catalog_net.inc`](../../runner/src/probe_catalog_net.inc) | Network Segmentation, Egress Filtering, DNS/TLS/VLAN & Perimeter Controls (`net_001..035`) | `35` |
| [`runner/src/probe_catalog_proto.inc`](../../runner/src/probe_catalog_proto.inc) | Network & Application Protocol Security (SMTP, SSH, Redis, SMB, TLS, HTTP/2) (`proto_001..030`) | `30` |
| [`runner/src/probe_catalog_client.inc`](../../runner/src/probe_catalog_client.inc) | Browser, CSP, CORS, Cookie, WebSocket & Client-Side Security Controls (`client_001..030`) | `30` |
| [`runner/src/probe_catalog_cicd.inc`](../../runner/src/probe_catalog_cicd.inc) | CI/CD Pipeline, Runner Isolation, Artifact Signing & Secret Hygiene (`cicd_001..025`) | `25` |
| **Total** | **11 Unified Pure C11 Catalogs** | **`1,191`** |

---

## 2. Manifest Distribution by MITRE ATT&CK Tactic Directory (`1,192` Manifests)

| Tactic Directory (`plugins/<tactic>/`) | MITRE Tactic ID | Plugin Manifests (`plugin.yaml`) |
| :--- | :---: | :---: |
| `defense_evasion` | `TA0005` | `258` |
| `credential_access` | `TA0006` | `212` |
| `initial_access` | `TA0001` | `177` |
| `discovery` | `TA0007` | `162` |
| `privilege_escalation` | `TA0004` | `80` |
| `impact` | `TA0040` | `64` |
| `persistence` | `TA0003` | `50` |
| `execution` | `TA0002` | `47` |
| `c2` | `TA0011` | `43` |
| `collection` | `TA0009` | `39` |
| `lateral_movement` | `TA0008` | `37` |
| `exfiltration` | `TA0010` | `20` |
| `reconnaissance` | `TA0043` | `3` |
| **Total** | **13 Directories** | **`1,192`** |

> [!NOTE]
> Resource Development (`TA0042`) probes (`T1583`–`T1588`) are stored under adjacent tactic directories (`c2/`, `credential_access/`, `defense_evasion/`, `persistence/`) while declaring `TA0042` / `resource_development` in their manifest and C metadata.

---

## 3. Probe Safety & Calibration Contract

Every probe registered in the runner and Control Plane catalogs must satisfy:

1. **Zero External Dependencies:** Pure C11 (`rico_probe.h` / `rico_probe_v4.h`); no Python, JVM, .NET, or shell runtime required on target hosts.
2. **Fail-Closed HTTP Calibration (`GEMINI.md` Section 7.3):**
   - All HTTP/AppSec probes resolve routes dynamically via `rico_probe_resolve_http_path` (`target_path` & `api_prefix`) and reject CRLF / control characters.
   - `HTTP 404` (`ENDPOINT_NOT_FOUND_404`), `HTTP 429` (`RATE_LIMITED_429`), and `HTTP 422` (`INVALID_ID_FORMAT_REJECTED_422`) are handled explicitly before security-failure verdicts to prevent false positives.
3. **Bounded Memory & Zero Residue:** Static/arena allocations only, verified under GCC/Clang ASan + UBSan and Valgrind with `0 bytes` leaked, plus mandatory `cleanup` and `verify_zero_residue` hooks.

---

## 4. Querying the Live Catalog

Rather than maintaining static hand-edited lists of over a thousand probes, inspect the live compiled catalog directly:

```bash
# List all compiled native C11 probes in the runner binary
./bin/rico-runner --catalog

# List and filter manifests through the Control Plane CLI
./bin/rico plugin list

# Or via MCP tools:
#   rico_plugin_catalog  (search by tactic, family, OS, or keyword)
#   rico_plugin_info     (inspect full YAML schema, parameters, and safety axioms)
#   rico_playbook_list   (list all 50 declarative DAG validation playbooks)
```
