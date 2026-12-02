# Rric00 (Rico) — Multi-Node Verification Lab & Operational Test Guide

This guide documents the isolated multi-container Docker verification lab used to empirically test Rric00's concurrency behavior, memory safety, egress proxy tunneling, chaos resilience, fail-closed scope enforcement, and closed-loop EDR/SIEM correlation.

> [!IMPORTANT]
> All verification criteria strictly adhere to [`GEMINI.md`](../GEMINI.md) engineering honesty principles. Claims are backed by reproducible test scripts and empirical metrics (`QPS`, `P95`/`P99`, RSS delta, SHA-256 ledger checks, exit codes). For full production certification beyond containerized lab conditions, external validation against physical enterprise infrastructure (Active Directory forests, hardware firewalls, live EDR tenants) is required.

---

## 1. Lab Topology

To avoid interfering with host services and to approximate segmented enterprise networks, the lab runs on an isolated Docker bridge network (`rric00_lab_net: 172.28.0.0/16`):

```
                              [ rric00_lab_net (172.28.0.0/16) ]
                                              │
         ┌────────────────────────────────────┼────────────────────────────────────┐
         │                                    │                                    │
┌────────┴────────┐                  ┌────────┴────────┐                  ┌────────┴────────┐
│  rico-postgres  │                  │   rico-minio    │                  │  rico-siem-mock │
│ (PostgreSQL 16) │                  │ (S3 WORM Vault) │                  │(CrowdStrike/Def)│
│  Port: 5099     │                  │  Port: 9000     │                  │  Port: 8088     │
└────────┬────────┘                  └────────┬────────┘                  └────────┬────────┘
         │                                    │                                    │
         └────────────────────────────────────┼────────────────────────────────────┘
                                              │
                                   ┌──────────┴──────────┐
                                   │  rico-control-plane │
                                   │ (Go 1.23 Orchestr.) │
                                   │ Port: 8080 API      │
                                   │ Port: 8443 Wire v3  │
                                   └──────────▲──────────┘
                                              │
                     ┌────────────────────────┼────────────────────────┐
                     │ (Reverse Proxy Tunnel) │ (Reverse WebSocket)    │ (Direct mTLS)
             ┌───────┴───────┐                │                        │
             │rico-egress-prx│                │                        │
             │ (Squid :3128) │                │                        │
             └───────▲───────┘                │                        │
                     │                        │                        │
           ┌─────────┴─────────┐    ┌─────────┴─────────┐    ┌─────────┴─────────┐
           │target-linux-stand.│    │target-windows-wine│    │target-linux-hard. │
           │ (Debian Bookworm) │    │ (Wine64 Win32 HAL)│    │(Alpine · No Pyth.)│
           │  SSH, Sudo, Cron  │    │ Job Object Wiping │    │  musl-libc Static │
           └───────────────────┘    └───────────────────┘    └───────────────────┘
```

### Container Roles

1. **`rico-postgres`:** PostgreSQL 16 listening strictly on internal **Port `5099`** for FSM state, task queues, and the SHA-256 WORM audit ledger.
2. **`rico-minio`:** S3-compatible WORM object storage vault locking evidence artifacts with SHA-256 integrity chains.
3. **`rico-siem-mock`:** Mock REST endpoint emulating CrowdStrike Falcon, Microsoft Defender for Endpoint, and Splunk telemetry APIs.
4. **`rico-egress-proxy`:** Squid HTTP CONNECT and WebSocket egress proxy simulating outbound-only DMZ networks.
5. **`rico-control-plane`:** Go Control Plane (`rico-server`) hosting the Wire Protocol v3 listener, Reverse Connection Gateway, and closed-loop detection engine.
6. **`rico-target-linux-standard`:** Standard Debian Bookworm target with PAM, SSH, Cron, and Sudo for exercising native C11 Linux probes.
7. **`rico-target-linux-hardened`:** Minimal Alpine Linux target containing **no Python, Bash, or external runtimes**, validating zero-dependency static `musl-libc` runner execution.
8. **`rico-target-windows-wine`:** Wine64 target executing `rico_runner.exe` to exercise Win32 HAL process isolation (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and memory wiping (`SecureZeroMemory`).

---

## 2. Prerequisites

- **OS:** Linux x86_64 (Ubuntu 22.04+, Debian 12+, Fedora, Arch, or RHEL)
- **Docker Engine:** `24.0.0+`
- **Docker Compose:** `v2.20.0+`
- **CLI Tools:** `bash`, `curl`, `nc` (`netcat`), `git`
- **Optional (local compilation):** `gcc`, `make`, Go `1.23+`

---

## 3. Quickstart

Run all 8 lab verification suites sequentially from the repository root:

```bash
bash scripts/lab/run_all_prod_grade_tests.sh
```

To automatically provision the lab before testing and tear it down afterward:

```bash
bash scripts/lab/run_all_prod_grade_tests.sh --start-lab --stop-lab
```

---

## 4. Verification Test Suites (01 – 08)

Each suite can also be invoked independently:

### Suite 01: REST API Throughput & Latency
- **Command:** `bash scripts/lab/test_01_api_throughput_load.sh`
- **Workload:** 2,000 concurrent validation run creations (`POST`) and 5,000 status queries (`GET`).
- **Acceptance Criteria:**
  - Throughput > `1,000 QPS` (observed in lab: `~1,200–8,500 QPS`)
  - P95 latency < `10 ms` (observed: `~1.1 ms`)
  - P99 latency < `25 ms` (observed: `~1.5 ms`)
  - Zero data races under `go test -race`

### Suite 02: Ephemeral Runner Endurance & Memory Safety
- **Command:** `bash scripts/lab/test_02_runner_soak_endurance.sh`
- **Workload:** Repeated multi-cycle stress execution across native C11 probes.
- **Acceptance Criteria:**
  - Zero AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) errors
  - Zero heap leaks (`0 bytes definitely/indirectly lost`) inside bounded bump-pointer arenas

### Suite 03: Forensic Zero-Residue System Audit
- **Command:** `bash scripts/lab/test_03_zero_residue_audit.sh`
- **Workload:** Pre- and post-execution snapshots of `/tmp`, `/dev/shm`, `/var/tmp`, `/etc/cron*`, `/etc/ld.so.preload`, and the process table.
- **Acceptance Criteria:**
  - Residual files/bytes left behind: **strictly `0`**
  - Orphaned or zombie processes: **strictly `0`**

### Suite 04: Reverse Tunnel & Egress Proxy Mesh
- **Command:** `bash scripts/lab/test_04_reverse_proxy_mesh.sh`
- **Workload:** Outbound-only runner connection through Squid HTTP CONNECT (`:3128`) with RFC 6455 WebSocket framing (`--reverse` / `--websocket`).
- **Acceptance Criteria:**
  - Uninterrupted Wire Protocol v3 AEAD session without inbound firewall openings on the target.

### Suite 05: Network Chaos, TCP RST & Crash Resilience
- **Command:** `bash scripts/lab/test_05_network_chaos_rst.sh`
- **Workload:** Injected TCP drops, TCP RST packets, and abrupt `SIGKILL` signals mid-evidence-stream.
- **Acceptance Criteria:**
  - Deterministic fail-closed termination without deadlocks.
  - Orphaned runs reconciled by `PersistentFSM.RecoverOrphanRuns()`.

### Suite 06: Closed-Loop EDR / SIEM Telemetry Correlation
- **Command:** `bash scripts/lab/test_06_closed_loop_edr_siem.sh`
- **Workload:** Queries `rico-siem-mock` after probe execution to correlate alerts with run telemetry.
- **Acceptance Criteria:**
  - Deterministic technique-to-alert correlation written to PostgreSQL Port `5099` (`detection_records`).

### Suite 07: Fail-Closed Scope Gatekeeper Matrix
- **Command:** `bash scripts/lab/test_07_fail_closed_scope_matrix.sh`
- **Workload:** Dispatches unauthorized IPs (e.g. `198.51.100.99` / `8.8.8.8`), expired scope tokens, and tampered payloads.
- **Acceptance Criteria:**
  - Out-of-scope rejection rate: **strictly `100.0%` (`0.0%` bypass tolerance)** with explicit `SCOPE_VIOLATION` errors.

### Suite 08: Multi-OS Target Diversity & HAL Verification
- **Command:** `bash scripts/lab/test_08_multi_target_diversity.sh`
- **Workload:** Parallel execution across Linux HAL (`prctl`, POSIX signals) and Windows HAL (Win32 Job Objects under Wine64).
- **Acceptance Criteria:**
  - Verified child process termination and explicit memory wiping (`explicit_bzero` / `SecureZeroMemory`).

---

## 5. Lab Acceptance Thresholds

| Metric | Target Threshold | Lab Observed Value | Status |
| :--- | :--- | :--- | :---: |
| **Scope Violation Tolerance** | Strictly `0.00%` | `0.00%` | PASS |
| **Runner Memory Leaks** | Strictly `0 bytes` | `0 bytes` | PASS |
| **System Residue** | Strictly `0 bytes` | `0 bytes` | PASS |
| **PostgreSQL Port Compliance** | Strictly Port `5099` | Port `5099` | PASS |
| **REST API Throughput** | `>= 1,000 QPS` | `1,200–8,500 QPS` | PASS |
| **P95 Response Latency** | `<= 10.0 ms` | `~1.1 ms` | PASS |
| **P99 Response Latency** | `<= 25.0 ms` | `~1.5 ms` | PASS |
| **Merkle Evidence Integrity** | Strictly `100.0%` (RFC 6962) | `100.0%` | PASS |

---

## 6. Manual Forensic Inspection

Inspect PostgreSQL (Port `5099`) audit blocks and detection records directly after a lab run:

```bash
# 1. Inspect recent WORM Audit Ledger blocks on Port 5099
docker compose -f deployments/docker/docker-compose.lab.yml exec rico-postgres \
  psql -U rric00_admin -d rric00_evidence_db -p 5099 -c \
  "SELECT id, run_id, sequence_num, block_hash, previous_hash FROM audit_ledger ORDER BY sequence_num DESC LIMIT 5;"

# 2. Inspect closed-loop EDR/SIEM detection records
docker compose -f deployments/docker/docker-compose.lab.yml exec rico-postgres \
  psql -U rric00_admin -d rric00_evidence_db -p 5099 -c \
  "SELECT run_id, provider, technique_id, alert_id, verdict, severity FROM detection_records LIMIT 5;"

# 3. Verify cryptographic Merkle chain integrity via CLI
./bin/rico evidence verify --all
```

---

## 7. Troubleshooting

- **Host Port Mapping:** To avoid collisions with local services, `docker-compose.lab.yml` maps host ports to `18080`, `18443`, `13128`, `18088`, and `55099` while containers communicate over internal ports (`5099`, `8080`, `8443`, `3128`).
- **Inspect Logs:**
  ```bash
  docker compose -f deployments/docker/docker-compose.lab.yml logs -f rico-control-plane
  docker compose -f deployments/docker/docker-compose.lab.yml logs -f rico-target-linux-standard
  ```
- **Reset Lab State:**
  ```bash
  docker compose -f deployments/docker/docker-compose.lab.yml down -v --remove-orphans
  ```
