#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 05: Network Chaos, TCP RST & Crash Resilience
#
# Scenarios:
#   - Scenario A: TCP sudden disconnect & read/write timeout handling
#   - Scenario B: TCP RST flag injection mid-evidence stream
#   - Scenario C: Abrupt runner SIGKILL crash & orphan process audit
#   - Scenario D: Control Plane PostgreSQL 5099 fault injection & partition recovery
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 05: NETWORK CHAOS, TCP RST & CRASH RESILIENCE"

log_info "1. Running C Runner crash resilience and TCP drop test harness..."
cd "$REPO_ROOT/runner"
make bin/test_crash_resilience >/dev/null
./bin/test_crash_resilience

log_info "2. Running Go Control Plane PostgreSQL 5099 fault injection suite..."
cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestChaos_PostgreSQL5099" ./internal/orchestrator/ -count=1

log_pass "Network chaos and crash resilience verified: clean fail-closed recovery confirmed!"
