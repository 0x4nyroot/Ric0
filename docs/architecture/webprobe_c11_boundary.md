# Ric0 Hybrid Web/API Validation Boundary: Go `webprobe` + `dom-sidecar` vs. Pure C11 Runner

## Purpose
This architectural decision record clarifies the runtime responsibilities between Ric0's Control-Plane Web Engine (`control-plane/internal/webprobe` + `services/dom-sidecar`) and the Ephemeral Pure C11 Probe Runner (`runner/` + `plugins/sdk/c/src/v4`), ensuring zero duplication, crisp security boundaries, and deterministic verification.

## Division of Responsibilities

| Domain | Primary Engine | Role of Secondary Layer | Rationale |
|---|---|---|---|
| **HTTP/2 Single-Packet Race, Raw Desync, WebSocket, gRPC, OAuth2/JWT, Multi-Step GraphQL & SaaS Workflows** | **Go `webprobe` (`control-plane/internal/webprobe`)** | None (Go native stack) | Full HTTP/2 HPACK frame control (`golang.org/x/net/http2`), TLS MITM proxy (`traffic_proxy.go`), cookie jars, Go concurrency, Ed25519/OAST correlation, and PostgreSQL `:5099` WORM attestation. |
| **SPA Crawling, DOM XSS, Prototype Pollution, `postMessage`, Stored XSS Execution** | **Chrome CDP Sidecar (`services/dom-sidecar/server.js`)** | Go `webprobe` orchestrator (`dom_exploit.go`) | Real headless Chromium execution, DOM taint sinks, Shadow DOM / iframe traversal, and source-map chunk route extraction. |
| **YAML Workflow & CVE Scanning** | **Go `template_engine.go` + `rico templates sync`** | Referenced via `TargetSurfaceModel` | Nuclei-compatible `cookie-reuse`, `batteringram`/`pitchfork`/`clusterbomb`, OAST callback correlation, and soft-404 calibration. |
| **Host, OS, Active Directory, K8s, Kernel, Raw Sockets & Low-FP Internal HTTP Checks (`appsec_*`, `weblogic_*`, `client_*`)** | **Pure C11 Runner (`runner/` + `plugins/sdk/c/src/v4`)** | Invoked by Master/Slave over mTLS gRPC | Minimal binary footprint (~200KB), direct syscall/OS probes, ALPN HTTP/2 + HPACK + gzip/DEFLATE + chunked + redirect decoding (`rico_http_codec.c`), strict baseline-delta FP suppression (`v4_confirm_baseline_absent_with_body`), and ephemeral process isolation. |

## Invariants
1. **No Raw HTTP/1.1 Mock Stubs in C11**: All HTTP assertions in `plugins/sdk/c/src/v4` MUST corroborate response status, markers, and baseline-delta inequality (`v4_bodies_equivalent` check prevents blind `markers == NULL` false positives).
2. **DB Port 5099 & Fail-Closed Scope**: Both `rico scan` and `rico-mcp` enforce loopback/RFC-1918 local gating or signed Ed25519 scope tokens, strictly prohibit port `5432`, and persist evidence artifacts & WORM ledgers to PostgreSQL Port `5099`.
3. **Closed-Loop Fix Verification**: Every confirmed finding exported to Jira/GitHub/Linear or HTML/SARIF reports carries a redacted cURL PoC and feeds back into `rico retest --report <scan_report.json>` for deterministic remediation verification.
