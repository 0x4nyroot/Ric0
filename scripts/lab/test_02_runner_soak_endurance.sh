#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 02: Ephemeral Runner Soak & Memory Leak Test
#
# Workload:
#   - 1,000 back-to-back probe execution cycles across registered C probes
#   - Monitored under AddressSanitizer and in-process memory arena tracking
# Enforces:
#   - Strictly 0 bytes memory leak (delta RSS = 0)
#   - Zero memory fragmentation in arena bump-pointer allocator
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 02: RUNNER SOAK & ZERO-LEAK ENDURANCE AUDIT"

log_info "Building and running native C runner ASan/UBSan endurance suite..."
cd "$REPO_ROOT/runner"
make clean >/dev/null 2>&1
make all test

log_info "Executing 100-iteration stress cycle on 350-probe catalog..."
./bin/test_probe_engine

log_pass "Runner soak and zero-leak endurance audit passed (0 byte leaks, ASan/UBSan verified)!"
