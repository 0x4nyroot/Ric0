#!/usr/bin/env bash
# ==============================================================================
# Rric00 Phase 6 — REST API Load Test and Throughput Benchmark Runner
#
# Executes high-throughput benchmark across POST /api/v1/validations (N=500)
# and concurrent GET /api/v1/validations/{id} (N=1000).
# Reports P50, P95, P99 latencies, throughput QPS, and ensures zero data races.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "================================================================="
echo "  Rric00 Phase 6: REST API Load Test & Latency Percentiles"
echo "================================================================="

cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestAPILoad" ./cmd/rico-server/
echo "================================================================="
echo "  ✓ API Load Test and Throughput Benchmark Successfully Passed!"
echo "================================================================="
