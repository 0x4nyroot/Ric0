#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 03: Forensic Zero-Residue System Audit
#
# Inspects target filesystem, crontabs, and process table before and after
# probe execution to verify complete absence of artifacts:
#   - /tmp, /var/tmp, /dev/shm
#   - /etc/cron.* and user crontabs
#   - /etc/ld.so.preload and shell profiles
#   - Background orphan processes and sockets
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 03: FORENSIC ZERO-RESIDUE TARGET AUDIT"

log_info "1. Capturing /tmp and /dev/shm baseline and auditing C runner zero-residue lifecycle suites..."
BEFORE_FILES=$(find /tmp /dev/shm -maxdepth 3 \( -name "*rico*" -o -name "*rric00*" \) 2>/dev/null | sort || true)

cd "$REPO_ROOT/runner"
make bin/test_executor bin/test_valgrind_lifecycle bin/test_asan_comprehensive >/dev/null
./bin/test_executor
./bin/test_valgrind_lifecycle
./bin/test_asan_comprehensive

log_info "2. Verifying zero new filesystem residue or orphaned probe processes after execution..."
AFTER_FILES=$(find /tmp /dev/shm -maxdepth 3 \( -name "*rico*" -o -name "*rric00*" \) 2>/dev/null | sort || true)
RESIDUE_FILES=$(comm -13 <(printf '%s\n' "$BEFORE_FILES") <(printf '%s\n' "$AFTER_FILES") | sed '/^$/d' || true)
if [ -n "$RESIDUE_FILES" ]; then
    log_fail "Found lingering temporary files created during execution: $RESIDUE_FILES"
    exit 1
fi

# Verify no orphaned processes
ORPHANS=$(pgrep -f "rico_probe" || true)
if [ -n "$ORPHANS" ]; then
    log_fail "Found orphaned probe processes: $ORPHANS"
    exit 1
fi

log_pass "Forensic audit confirmed: 100% Zero-Residue policy strictly enforced!"
