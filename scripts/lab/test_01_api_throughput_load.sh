#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 01: High-Throughput REST API & Latency SLA Test
#
# Workload:
#   - 2,000 concurrent POST /api/v1/validations
#   - 5,000 concurrent GET /api/v1/validations/{id}
# Enforces:
#   - SLA: Throughput > 1,000 QPS
#   - SLA: P95 Latency < 10.0 ms, P99 < 25.0 ms
#   - Race condition check (-race) with zero data races
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 01: REST API THROUGHPUT & LATENCY SLA BENCHMARK"

cd "$REPO_ROOT/control-plane"

log_info "Executing high-concurrency API load test with Go race detector..."
go test -v -race -run "TestAPILoad" ./cmd/rico-server/ -count=1

log_pass "REST API Throughput and Latency SLAs successfully verified (0 races, SLA passed)!"
