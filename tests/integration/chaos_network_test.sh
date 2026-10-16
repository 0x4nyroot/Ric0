#!/usr/bin/env bash
# ==============================================================================
# Rric00 Phase 6 — TCP Connection Drop & Runner Crash Resilience Chaos Runner
#
# Simulates mid-stream network disconnections, TCP RST injections,
# and verifies abrupt SIGKILL / SIGTERM resilience with zero residue.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "================================================================="
echo "  Rric00 Phase 6: TCP Drop & Runner Crash Resilience Chaos Suite"
echo "================================================================="

cd "$REPO_ROOT/runner"

echo "[CHAOS] Compiling bin/test_crash_resilience..."
make bin/test_crash_resilience

echo "[CHAOS] Executing test_crash_resilience binary..."
./bin/test_crash_resilience

echo "[CHAOS] Running Valgrind leak audit on crash resilience test if available..."
if command -v valgrind > /dev/null 2>&1; then
    valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./bin/test_crash_resilience
    echo "  ✓ Valgrind reported 0 leaks on crash resilience harness."
fi

echo "================================================================="
echo "  ✓ TCP Drop & Runner Crash Resilience Suite Successfully Passed!"
echo "================================================================="
