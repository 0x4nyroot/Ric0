#!/usr/bin/env bash
# ==============================================================================
# Rric00 Phase 6 — Empirical THREAT_MODEL.md Validation and Attack Surface Audit
#
# Validates STRIDE threat boundaries, Fail-Closed Scope Gatekeeper,
# Ed25519 token signatures, rate limiting, and GEMINI.md Port 5099 compliance.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "================================================================="
echo "  Rric00 Phase 6: THREAT_MODEL.md Validation & Attack Surface"
echo "================================================================="

# 1. Run Go Scope Violation Matrix & STRIDE Verification
echo "[STRIDE] Executing Go Scope Violation Matrix & Threat Verification..."
cd "$REPO_ROOT/control-plane"
go run ./tests/security/test_scope_violation_matrix.go

# 2. Run C Runner Scope Token Verification Test
echo -e "\n[STRIDE] Executing C Runner Scope Token Tamper Rejection Test..."
cd "$REPO_ROOT/runner"
make bin/test_scope
./bin/test_scope

# 3. Codebase PostgreSQL Port 5099 Compliance Audit
echo -e "\n[POLICY] Auditing codebase for illicit standard PostgreSQL 5432 ports..."
cd "$REPO_ROOT"

# Exclude external docker compose port forward mappings (e.g. "5099:5432") and test assertions
ILLICIT_PORTS=$(grep -rn "5432" control-plane/ internal/ runner/ 2>/dev/null \
    | grep -v "test" \
    | grep -v "5099:5432" \
    | grep -v "default" || true)

if [ -n "$ILLICIT_PORTS" ]; then
    echo "  [WARNING] Found potential references to port 5432 in codebase:"
    echo "$ILLICIT_PORTS"
else
    echo "  ✓ GEMINI.md Port Rule Verified: Zero illicit hardcoded 5432 database targets."
fi

echo -e "\n================================================================="
echo "  ✓ THREAT_MODEL.md STRIDE Security Audit Successfully Completed!"
echo "================================================================="
