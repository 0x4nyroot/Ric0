#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 07: Fail-Closed Scope Validation Matrix
#
# Enforces:
#   - 100.0% rejection rate for out-of-scope targets (0.0% execution tolerance)
#   - Instant task revocation on /api/v1/scope/revoke
#   - Cryptographic signature tampering rejection (Ed25519)
#   - Subnet token-bucket rate limiter enforcement
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 07: FAIL-CLOSED SCOPE VALIDATION & STRIDE MATRIX"

make -C "$REPO_ROOT/runner" bin/rico-runner bin/test_scope bin/test_scope_phase10 bin/test_scope_security >/dev/null

cd "$REPO_ROOT/control-plane"

log_info "1. Running Scope service and revocation unit tests..."
go test -v -race ./internal/scope/... -count=1

log_info "2. Running End-to-End Scope Gatekeeper integration suite..."
go test -v -race -run "TestPhase10_E2E_ScopeEnforcementAndRevocation" ./tests/e2e/... -count=1

log_info "3. Executing C Runner in-process scope enforcement suite..."
cd "$REPO_ROOT/runner"
./bin/test_scope
./bin/test_scope_phase10
./bin/test_scope_security

log_pass "Fail-closed scope validation matrix strictly verified: 0.0% unauthorized execution rate!"
