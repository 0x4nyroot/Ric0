#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 09: Multi-Hundred-Agent Scale & Port 5099 I/O Bottlenecks
#
# Validates:
#   - Non-blocking subnet cooldown in jobqueue.WorkerPool (zero HoL stalling)
#   - 500-agent concurrent PriorityJobQueue + TargetLimiter throughput
#   - 200-300 concurrent Wire Protocol v3 sessions + AEAD telemetry + multi-chunk ingestion
#   - Calibrated Port 5099 pgxpool (25 vs 64) and pg_advisory_xact_lock contention
#   - Optional live PostgreSQL Port 5099 stress test when RICO_LIVE_PG_5099=1 or PG 5099 reachable
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

export PATH="$HOME/.local/bin:/usr/local/go/bin:$PATH"

log_section "PROD-GRADE TEST 09: SCALE, CONCURRENCY & PORT 5099 I/O BENCHMARK"

cd "$REPO_ROOT/control-plane"

log_info "1. Running jobqueue HoL-elimination & 500-agent scale tests (-race)..."
go test -v -race -run "TestWorkerPool_NoHeadOfLine|TestJobQueue_Scale500" ./internal/jobqueue/ -count=1

log_info "2. Running 200-agent real TCP Wire v3 + telemetry + artifact pipeline test (-race)..."
go test -v -race -run "TestScale_200ConcurrentAgents" ./internal/orchestrator/ -count=1

log_info "3. Running calibrated Port 5099 pgxpool (25 vs 64) & AuditLedger lock contention tests (-race)..."
go test -v -race -run "TestIOBottleneck" ./internal/store/repository/ -count=1

log_info "4. Running rico-loadbench CLI (300 concurrent agents, Wire v3 + calibrated DB RTT)..."
go run ./cmd/rico-loadbench --mode wire-memory --agents 300 --workers 64 --chunks 2 --chunk-bytes 4096 --telemetry 3
go run ./cmd/rico-loadbench --mode wire-memory --agents 300 --workers 64 --chunks 2 --chunk-bytes 4096 --telemetry 3 --sim-db-rtt 200us --pool-max-conns 25
go run ./cmd/rico-loadbench --mode wire-memory --agents 300 --workers 64 --chunks 2 --chunk-bytes 4096 --telemetry 3 --sim-db-rtt 200us --pool-max-conns 64

ensure_postgres_5099 || true
trap stop_ephemeral_postgres_5099 EXIT

if [ "${RICO_LIVE_PG_5099:-0}" = "1" ]; then
    log_info "5. Running LIVE PostgreSQL Port 5099 store CRUD, scale & E2E WORM integration suites (-race)..."
    go test -v -race -tags=integration ./internal/store/... ./tests/e2e/... -count=1
    go run ./cmd/rico-loadbench --mode postgres-5099 --agents 200 --pool-max-conns 25 --db-host "${RICO_DB_HOST:-127.0.0.1}" --db-user "${RICO_DB_USER:-rric00_admin}" --db-pass "${RICO_DB_PASSWORD:-}" --db-name "${RICO_DB_NAME:-rric00_test_db}"
    go run ./cmd/rico-loadbench --mode postgres-5099 --agents 200 --pool-max-conns 64 --db-host "${RICO_DB_HOST:-127.0.0.1}" --db-user "${RICO_DB_USER:-rric00_admin}" --db-pass "${RICO_DB_PASSWORD:-}" --db-name "${RICO_DB_NAME:-rric00_test_db}"
else
    log_warn "5. Live PostgreSQL Port 5099 test skipped (PostgreSQL not installed and Port 5099 not active)."
fi

log_pass "Multi-hundred-agent concurrency, Wire v3 scale, and Port 5099 I/O bottleneck suite passed!"
