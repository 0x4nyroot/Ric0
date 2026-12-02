# Rric00 — Load, Concurrency & PostgreSQL Port 5099 I/O Bottleneck Benchmark Report

> **Binding Standard:** [`GEMINI.md`](../../GEMINI.md) (Engineering Honesty, $T = N / \text{Rate}$ Mathematical Consistency, Internal Queue vs. Network/DB RTT Separation, Mandatory PostgreSQL Port `5099`)  
> **Reference Test Hardware:** `12th Gen Intel(R) Core(TM) i5-12450H` (`12` CPU threads), `23 GiB` RAM, Linux x86_64, `go1.23.6 linux/amd64`, `PostgreSQL 16.15`

---

## 1. Scope & Measurement Methodology

This benchmark empirically measures Control Plane `jobqueue`, Wire Protocol v3 session orchestration (`orchestrator`), and PostgreSQL Port `5099` (`store` / `repository`) I/O contention under concurrent multi-agent load generating encrypted AEAD telemetry and multi-chunk forensic evidence artifacts.

**Transparency Boundary (`GEMINI.md` Rule 1):**
- Job queue, Wire Protocol v3 (real OS loopback TCP sockets, X25519 + Ed25519 handshakes, ChaCha20-Poly1305 AEAD, SHA-256 + Ed25519 evidence attestation), and `-race` concurrency suites were executed directly on the reference Linux host.
- PostgreSQL `5099` contention was measured using both a calibrated `DBTX` + `Transactor` model (`simSQLRTT = 200µs–250µs`) and a live **PostgreSQL 16.15** server (`127.0.0.1:5099`, `fsync=on`, `synchronous_commit=on`, `max_connections=200`) via [`db_load_integration_test.go`](../../control-plane/internal/store/db_load_integration_test.go) and [`cmd/rico-loadbench --mode postgres-5099`](../../control-plane/cmd/rico-loadbench/main.go).

---

## 2. Identified Bottlenecks & Architectural Fixes

1. **`jobqueue.WorkerPool` Head-of-Line (HoL) Blocking ([`worker_pool.go`](../../control-plane/internal/jobqueue/worker_pool.go)):**
   - **Before:** The single `dispatcherLoop` goroutine called `time.After(retryAfter)` inline whenever a `/24` subnet hit its `TargetLimiter` quota, stalling unrelated healthy subnets and `PriorityEmergency` jobs by up to `500 ms`.
   - **Fix:** Rate-limited jobs are offloaded to a dedicated min-heap `cooldownLoop`, making `dispatcherLoop` non-blocking. `PriorityJobQueue.Metrics()` and `WorkerPool.Metrics()` instrument internal queue wait (`AvgQueueWait`, `MaxQueueWait`) separately from execution latency.
2. **Hardcoded PostgreSQL Port `5099` Pool Ceiling ([`postgres.go`](../../control-plane/internal/store/postgres.go), [`config.go`](../../control-plane/internal/store/config.go)):**
   - **Before:** `BuildConnectionString` hardcoded `pool_max_conns=25` without exposing `pgxpool` saturation counters (`EmptyAcquireCount`, `AcquireDuration`).
   - **Fix:** Preserving strict Port `5099` enforcement, `PoolMaxConns` / `PoolMinConns` (`RICO_DB_POOL_MAX_CONNS`, `--db-pool-max-conns`) are configurable and instrumented via `SnapshotPoolStats(pool)`.
3. **`WireSession` Socket Write & IP Lookup Lock Contention ([`dispatcher.go`](../../control-plane/internal/orchestrator/dispatcher.go)):**
   - **Before:** `FindSessionByIP` / `FindIdleSessionByIP` acquired each session's `s.writeMu` socket write mutex and re-parsed `net.ParseIP()` while scanning active sessions.
   - **Fix:** IP metadata moved under a dedicated `ipMu sync.RWMutex` with pre-parsed `net.IP` slices (`hasParsedIP`), eliminating contention with TCP frame writes.

---

## 3. Empirical Benchmark Results

### 3.1 `jobqueue` Subnet HoL Elimination & 500-Agent Concurrency (`go test -race`)

| Test / Benchmark | Workload | Measured Result |
| :--- | :--- | :--- |
| `TestWorkerPool_NoHeadOfLineBlockingAcrossSubnets` | 6 throttled (`10.10.1.0/24`) + 10 healthy subnet jobs | 10 healthy subnet jobs finished in **`2.47 ms`** while the throttled subnet waited |
| `TestJobQueue_Scale500AgentsConcurrentDispatch` | 500 concurrent producers, 2,500 jobs, 100 subnets, 64 workers | **`52.62 ms`** (`47,511.64 jobs/s`), Avg Queue Wait: `22.11 ms` (Max `38.82 ms`), 0 drops/leaks |
| `BenchmarkPriorityJobQueue_PushPop` (`Preloaded_100` / `500`) | Heap `Push + TryPop` | `419.2 ns/op` (`251 B/op`) / `454.1 ns/op` (`248 B/op`) |
| `BenchmarkTargetLimiter_Allow_500Subnets` | 500 `/24` subnets parallel token check | `73.65 ns/op` (`35 B/op`) |
| `BenchmarkWorkerPool_Throughput` (`16` / `64` workers) | End-to-end queue-to-worker dispatch | `1,957 ns/op` / `1,857 ns/op` |

### 3.2 Real OS Loopback TCP Wire v3 + Telemetry + Artifact Pipeline

1. **`TestScale_200ConcurrentAgents_WireTelemetryAndArtifacts` (`-race` enabled):**
   - **Handshake Storm (`200` concurrent X25519 + Ed25519 agents):** `89.11 ms` (`2,244.5 hs/s`), `P50 = 55.69 ms`, `P95 = 73.42 ms`, `P99 = 75.74 ms`
   - **AEAD Encrypted Telemetry (`600` heartbeat probes):** `5.02 ms` (`119,535.4 probes/s`), RTT `P50 = 340 µs`, `P95 = 2.24 ms`, `P99 = 2.78 ms`
   - **Multi-Chunk Artifacts + WORM Ledger (`200` runs × `4 KB`):** `314.43 ms` (`636.1 runs/s`), Avg Queue Wait: `511.1 µs` (Max `7.20 ms`), E2E `P50 = 3.82 ms`, `P95 = 40.62 ms`, `P99 = 46.36 ms`, `201` Ledger blocks verified (`VerifyFullChain`), `0` goroutine leaks.

2. **`rico-loadbench` (`300` concurrent agents, `64` workers, `2×4 KB` artifacts, `900` AEAD telemetry probes):**

| Scenario | Total Time | Rate (`N / T`) | Handshake Rate | Telemetry Rate | Queue Avg / Max | Pool `EmptyAcquires` & Wait | Errors / Leaks |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `wire-memory` (`SimRTT=0µs`, `Pool=25`) | `111.35 ms` | **`2,694.12 runs/s`** | `5,342.05 hs/s` | `174,690.73 /s` | `0.042 ms` / `0.567 ms` | `0` / `0.00 ms` | `0` / `0` (`+0.81 MB`) |
| `wire-memory` (`SimRTT=200µs`, `Pool=25`) | `947.19 ms` | **`316.73 runs/s`** | `6,893.32 hs/s` | `253,207.58 /s` | `102.91 ms` / `450.89 ms` | **`955`** / **`10,327.33 ms`** | `0` / `0` (`+0.78 MB`) |
| `wire-memory` (`SimRTT=200µs`, `Pool=64`) | `933.42 ms` | **`321.40 runs/s`** | `4,421.95 hs/s` | `133,247.80 /s` | `110.74 ms` / `476.42 ms` | `920` / **`2,259.39 ms`** (`-78%`) | `0` / `0` (`+0.83 MB`) |

### 3.3 Calibrated Port `5099` I/O & Lock Contention Analysis (`internal/store/repository`)

| Workload (`200` concurrent agents) | `PoolMaxConns=25` | `PoolMaxConns=64` | Bottleneck Observation |
| :--- | :--- | :--- | :--- |
| **Row-parallel `validation_runs` (`Create` + 7×`SELECT FOR UPDATE`) + `evidence_artifacts` (`simRTT=250µs`)** | `106.05 ms` (`1,886.0 runs/s`), `P99 = 103.95 ms`, `EmptyAcq = 1,775/1,800`, `MaxWait = 16.29 ms` | `28.74 ms` (**`6,958.8 runs/s`**), `P99 = 26.06 ms`, `EmptyAcq = 1,692/1,800`, `MaxWait = 3.89 ms` | Raising `PoolMaxConns` `25 -> 64` yielded **`3.69x`** throughput improvement |
| **Serialized `audit_ledger` (`pg_advisory_xact_lock` + `LedgerService.mu`, 4 SQL RTTs, `simRTT=200µs`)** | `1.085 s` (**`184.4 blocks/s`**), `P99 = 1.080 s`, `EmptyAcq = 0` | `1.089 s` (**`183.7 blocks/s`**), `P99 = 1.081 s`, `EmptyAcq = 0` | **Structural ceiling:** Global hash-chain serialization (`~184 blocks/s`) bounds ledger writes regardless of pool size |
| `BenchmarkCalibratedStore_RowOps` (`simRTT=100µs`) | `83,569 ns/op` | `22,803 ns/op` (**`3.66x` faster**) | Pool concurrency dominates row-parallel operations |

### 3.4 Live PostgreSQL 16.15 (Port `5099`, `fsync=on`) Empirical Measurements

Executed against live `PostgreSQL 16.15` (`127.0.0.1:5099`, `max_connections=200`, `shared_buffers=128MB`, `fsync=on`, `synchronous_commit=on`):

| Live Port `5099` Test (`N = 200` concurrent agents) | `PoolMaxConns=25` | `PoolMaxConns=64` | Observed I/O Characteristics |
| :--- | :--- | :--- | :--- |
| **`TestIntegration_Port5099_ScaleAndIOBottlenecks` — Row + Artifact Burst** (`Create` + 7×`UpdateStatus` + `InsertArtifact`) | `88.06 ms` (**`2,271.2 runs/s`**), `P50 = 84.44 ms`, `P95 = 87.00 ms`, `P99 = 87.26 ms`, `EmptyAcq = 1,800`, `AcquireWait = 14.81 s` | `111.42 ms` (**`1,795.0 runs/s`**), `P50 = 105.78 ms`, `P95 = 109.99 ms`, `P99 = 110.91 ms`, `EmptyAcq = 1,768`, `AcquireWait = 15.87 s` | On local NVMe + 12 CPU threads under `fsync=on` WAL flush, 25 connections produce less backend context-switch/WAL contention than 64 |
| **`TestIntegration_Port5099_ScaleAndIOBottlenecks` — WORM AuditLedger Burst** (`RecordAttestedEvent` + `pg_advisory_xact_lock`) | `122.95 ms` (**`1,626.7 blocks/s`**), `P50 = 49.93 ms`, `P95 = 117.87 ms`, `P99 = 122.20 ms`, `AcquiredConns = 0` | `113.58 ms` (**`1,760.9 blocks/s`**), `P50 = 49.82 ms`, `P95 = 107.50 ms`, `P99 = 112.17 ms`, `AcquiredConns = 0` | Application-side serialization prevents pool starvation (`EmptyAcquire=0`); WAL commit latency sets the `~1,627–1,761 blocks/s` ceiling |
| **`rico-loadbench --mode postgres-5099 --agents 200`** (Full FSM + Artifact + WORM Ledger + `VerifyFullChain`) | `237.54 ms` (**`841.97 runs/s`**), `P50 = 171.16 ms`, `P95 = 231.20 ms`, `P99 = 236.12 ms`, `Blocks = 601 (Verified=true)`, `Errors = 0`, `LeakedConns = 0` | `231.93 ms` (**`862.31 runs/s`**), `P50 = 168.01 ms`, `P95 = 224.37 ms`, `P99 = 230.22 ms`, `Blocks = 801 (Verified=true)`, `Errors = 0`, `LeakedConns = 0` | $T = N / \text{Rate}$ (`200 / 0.23754s = 841.97 runs/s`, `200 / 0.23193s = 862.31 runs/s`) exact; `0` connection/goroutine leaks |

---

## 4. Reproducing These Benchmarks

```bash
cd control-plane

# 1. Job queue, Wire v3 loopback, and calibrated repository contention tests (-race)
go test -race -v ./internal/jobqueue -run 'TestWorkerPool_NoHeadOfLine|TestJobQueue_Scale500'
go test -race -v ./internal/orchestrator -run TestScale_200ConcurrentAgents

# 2. Live PostgreSQL 16 (Port 5099) integration load test
go test -tags=integration -v ./internal/store -run TestIntegration_Port5099_ScaleAndIOBottlenecks

# 3. Standalone load generator against live Port 5099
go run ./cmd/rico-loadbench --mode postgres-5099 --agents 200 --db-port 5099
```
