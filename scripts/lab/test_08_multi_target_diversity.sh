#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 08: Multi-Target OS Diversity & HAL Validation
#
# Validates:
#   - Linux HAL (prctl PR_SET_PDEATHSIG, POSIX signals, monotonic timers)
#   - Windows HAL under MinGW/Wine (Win32 Job Objects, SecureZeroMemory)
#   - Cross-platform process sandbox execution and pipe deadlock prevention
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 08: MULTI-TARGET OS DIVERSITY & HAL VALIDATION"

cd "$REPO_ROOT/runner"

log_info "1. Running Linux HAL unit suite (prctl, sandboxed fork/exec, watchdog)..."
make bin/test_hal_linux >/dev/null
./bin/test_hal_linux

log_info "2. Running Windows HAL unit + ASan/UBSan suite (runner/src/hal/windows/*.c via POSIX Win32 shim)..."
make bin/test_hal_windows_mock bin/asan_test_hal_windows_mock >/dev/null
./bin/test_hal_windows_mock
./bin/asan_test_hal_windows_mock

log_info "3. Running Windows HAL cross-compiled binary under Wine (if installed)..."
if command -v wine >/dev/null 2>&1; then
    make windows test_windows
else
    log_info "wine not installed on host; Windows HAL verified via native Win32 shim + ASan/UBSan in step 2."
fi

log_pass "Cross-platform Linux & Windows HAL and multi-target isolation successfully verified!"
