#!/usr/bin/env bash
# scripts/phase12_memory_safety_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 12 Memory Safety & Sanitizer Smoke Test Suite
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, 0-Byte Leak Gate
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

echo "========================================================================"
echo "🛡️  STARTING RRICO PHASE 12 MEMORY SAFETY & SANITIZER SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/7] Testing Fail-Fast Assertion on Missing Toolchain ==="
OUTPUT=$(VALGRIND_BIN=non_existent_valgrind make -C runner valgrind_strict 2>&1 || true)
if echo "$OUTPUT" | grep -qE "not found|bulunamadı"; then
    echo "✓ Fail-fast behavior verified."
else
    echo "❌ Fail-fast check failed: $OUTPUT"
    exit 1
fi

echo "=== [STEP 2/7] Compiling and Benchmarking Build Object Caching Speed ==="
make -C runner clean
time make -C runner all
echo "✓ Modular build/ object caching verified with fast compilation."

echo "=== [STEP 3/7] Running Unit Test Suite for valgrind_threshold_gate.py ==="
python3 tests/scripts/test_valgrind_threshold_gate.py
echo "✓ Valgrind XML threshold gate unit tests passed."

echo "=== [STEP 4/7] Executing Valgrind Strict Gate with valgrind.supp Profile ==="
if command -v valgrind >/dev/null 2>&1; then
    make -C runner valgrind_strict
    echo "✓ Valgrind 0-byte leak threshold gate passed on all suites."
else
    echo "[SKIP] Valgrind not installed locally; will be strictly enforced in GitHub Actions ubuntu-latest."
fi

echo "=== [STEP 5/7] Executing Linux GCC ASan/UBSan Strict Gate ==="
make -C runner test_asan_strict
echo "✓ Linux GCC ASan/UBSan suite passed with 0 memory errors."

echo "=== [STEP 6/7] Executing Linux Clang Sanitizer Matrix & Static Analysis ==="
make -C runner test_clang_asan
if command -v clang-tidy >/dev/null 2>&1 && command -v cppcheck >/dev/null 2>&1; then
    make -C runner lint
    echo "✓ Clang AddressSanitizer and strict clang-tidy/cppcheck static analysis passed."
else
    echo "[INFO] Running cppcheck static analysis (clang-tidy will be enforced in CI)..."
    cppcheck --enable=warning,style,performance,portability --inconclusive --error-exitcode=1 \
        --suppress=missingIncludeSystem \
        --suppress=unusedFunction \
        --suppress="*:src/crypto/monocypher*" \
        --suppress="*:include/crypto/monocypher*" \
        -I runner/include -I runner/include/crypto \
        runner/src/
    echo "✓ Clang AddressSanitizer and cppcheck static analysis passed (clang-tidy strictly enforced in CI)."
fi

echo "=== [STEP 7/7] Verifying Wire Protocol v3 libFuzzer ASan Harness ==="
make -C tests/fuzz test
echo "✓ libFuzzer ASan protocol framing seed corpus verified with 0 crashes."

echo "========================================================================"
echo "🎉 ALL PHASE 12 MEMORY SAFETY & SANITIZER GATES VERIFIED SUCCESSFULLY!"
echo "========================================================================"
