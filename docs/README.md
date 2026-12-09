# Ric0 Documentation

Welcome to the documentation for **Ric0** — an Evidence-Driven Security Validation Platform.

## Documentation Map

### Getting Started & Operations
- [**Usage Guide & Command Reference**](USAGE_GUIDE.md) — End-to-end build instructions, PostgreSQL Port `5099` setup, CLI/Server usage, C11 runner invocation, AppSec probes, WORM evidence verification, clustering, and MCP setup.
- [**Multi-Node Verification Lab**](VERIFICATION_LAB.md) — Isolated 8-container Docker lab topology and automated verification suites (throughput, ASan/UBSan endurance, zero-residue audit, proxy tunneling, chaos resilience, EDR correlation, fail-closed scope, multi-OS HAL).

### Architecture & Specifications
- [**System Architecture**](architecture/ARCHITECTURE.md) — High-level component design covering the Go Control Plane, WebProbe engine, pure C11 Ephemeral Runner, Wire Protocol v3, WORM Evidence Ledger, DAG Playbooks, and MCP gateway.
- [**WebProbe vs. C11 Runner Boundary**](architecture/webprobe_c11_boundary.md) — Strategic division of responsibilities between Go `webprobe` + `dom-sidecar` and Pure C11 `rico-runner`.
- [**Native Go MCP Server**](architecture/native_go_mcp_server.md) — Full specification of the `101` MCP tools, `37` resources, `24` prompts, and client configurations for Claude Code, Gemini CLI, Antigravity, Cursor, and Windsurf.
- [**Plugin Coverage Matrix**](architecture/plugin_coverage_matrix.md) — Breakdown of the `1,192` plugin manifests (`1,191` compiled pure C11 probes across `11` runner catalogs and `13` MITRE ATT&CK tactic directories) plus `52` DAG playbooks.

### Security & Governance
- [**Threat Model & Security Boundaries**](security/THREAT_MODEL.md) — Authorized-use scope, Fail-Closed Scope Gatekeeper, Ed25519 intent verification & CRL killswitch, Wire Protocol v3 AEAD guarantees, Zero-Residue policy, and STRIDE boundary analysis.
- [**Engineering Principles & Honesty Rules (`GEMINI.md`)**](../GEMINI.md) — Binding rules for empirical reporting, mathematical consistency ($T = N / \text{Rate}$), mandatory PostgreSQL Port `5099`, Zero-Residue execution, and fail-closed HTTP calibration.

### Benchmarks & Verification Reports
- [**Empirical Verification Report**](benchmarks/VERIFICATION_REPORT.md) — Consolidated KPI verification matrix across memory safety, race detection, fuzzing, egress proxy soak, live Port `5099` load, and AD/Kerberos XDR correlation.
- [**Load, Concurrency & Port 5099 I/O Benchmark**](benchmarks/LOAD_SCALE_BENCHMARK.md) — Detailed bottleneck analysis and live `PostgreSQL 16.15` (Port `5099`) throughput/latency measurements with reproduction commands.

### Component READMEs
- [**Native C Validation Probes (`plugins/`)**](../plugins/README.md)
- [**Python Validation SDK (`plugins/sdk/python/`)**](../plugins/sdk/python/README.md)
- [**AI Model Skill Suite (`skills/`)**](../skills/README.md)
- [**Cluster Systemd Deployment (`deployments/systemd/`)**](../deployments/systemd/README.md)
- [**Platform Test Suites (`tests/`)**](../tests/README.md)
