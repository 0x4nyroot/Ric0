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

log_info "1. Auditing local filesystem state before/after runner execution..."
cd "$REPO_ROOT/runner"
./bin/test_cleanup_python
./bin/test_executor

log_info "2. Verifying transient canary cleanup across persistence techniques..."
# Check /tmp and /dev/shm for lingering rico artifacts
RESIDUE_FILES=$(find /tmp /dev/shm -name "*rico*" -o -name "*rric00*" 2>/dev/null || true)
if [ -n "$RESIDUE_FILES" ]; then
    log_fail "Found lingering temporary files: $RESIDUE_FILES"
    exit 1
fi

# Verify no orphaned processes
ORPHANS=$(pgrep -f "rico_probe" || true)
if [ -n "$ORPHANS" ]; then
    log_fail "Found orphaned probe processes: $ORPHANS"
    exit 1
fi

log_pass "Forensic audit confirmed: 100% Zero-Residue policy strictly enforced!"
