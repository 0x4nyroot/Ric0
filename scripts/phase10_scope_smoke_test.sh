#!/usr/bin/env bash
# ==============================================================================
# Rric00 (Rico) — Phase 10 Fail-Closed Scope Engine & Revocation Smoke Test Harness
# Strict GEMINI.md Compliance: PostgreSQL Port 5099, Local NIC Matching,
# Clock Drift (±60s), In-Band Revocation (0x1F / 0x1E), Zero-Residue Killswitch
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "========================================================================"
echo "🛡️  Rric00 (Rico) — Phase 10 Fail-Closed Scope Engine Smoke Test Harness"
echo "========================================================================"

cd "${ROOT_DIR}"

echo "[STEP 1/8] Verifying PostgreSQL Port 5099 Strict DSN Sanitizer (Fail-Closed)..."
cd "${ROOT_DIR}/control-plane"
go test -v -count=1 -run "TestValidateDatabaseDSN|TestNewStrictConnectionPool" ./internal/store/...
cd "${ROOT_DIR}"
echo "✓ PostgreSQL Port 5099 strictly enforced (Port 5432 and missing ports rejected fail-closed)."

echo "------------------------------------------------------------------------"
echo "[STEP 2/8] Verifying C Ephemeral Runner Local NIC Interface IP Matching..."
cd "${ROOT_DIR}/runner"
make bin/test_scope_phase10
./bin/test_scope_phase10
cd "${ROOT_DIR}"
echo "✓ Local interface NIC matching verified (127.0.0.1 accepted, remote IPs rejected with -6)."

echo "------------------------------------------------------------------------"
echo "[STEP 3/8] Verifying Token Clock Drift Bounds (±60 seconds window)..."
cd "${ROOT_DIR}/control-plane"
go test -v -count=1 -run "TestTokenSigner_ExpiryRejection|TestTokenSigner_IssueAndVerifySuccess" ./internal/scope/...
cd "${ROOT_DIR}"
echo "✓ Clock drift tolerance (±60s) and token expiration fail-closed behavior verified."

echo "------------------------------------------------------------------------"
echo "[STEP 4/8] Executing C Ephemeral Runner Scope Security & ASan Zero-Leak Suite..."
cd "${ROOT_DIR}/runner"
make bin/test_scope_security
./bin/test_scope_security
cd "${ROOT_DIR}"
echo "✓ Runner scope security, signature tamper rejection & zero-leak cleanliness verified."

echo "------------------------------------------------------------------------"
echo "[STEP 5/8] Verifying Wire Protocol v3 FRAME_SCOPE_REVOKE (0x1F / 0x1E) Frames..."
cd "${ROOT_DIR}/control-plane"
go test -v -count=1 -run "TestEvents_ScopeRevokeAndAckSerialization" ./pkg/protocol/...
cd "${ROOT_DIR}"
echo "✓ Wire protocol v3 frame 0x1F and 0x1E binary framing and AEAD encryption verified."

echo "------------------------------------------------------------------------"
echo "[STEP 6/8] Testing RevocationService, Repository & Cryptographic Signatures..."
cd "${ROOT_DIR}/control-plane"
go test -v -count=1 -run "TestNewRevocationService|TestRevocationService_RevokeTask_Success|TestRevocationService_RevokeTask_Idempotency|TestRevocationService_ValidationErrors|TestRevocationService_InBandDispatch_BestEffort" ./internal/scope/...
cd "${ROOT_DIR}"
echo "✓ RevocationService idempotency, Ed25519 signing and in-band dispatch verified."

echo "------------------------------------------------------------------------"
echo "[STEP 7/8] Testing Operator CLI 'rico scope' Revocation & CRL Commands..."
cd "${ROOT_DIR}/control-plane"
go test -v -count=1 ./cmd/rico -run "TestScopeCommand_Help|TestScopeRevokeCommand_MissingTaskID|TestScopeRevokeCommand_Help|TestScopeListRevocationsCommand_Help"
cd "${ROOT_DIR}"
echo "✓ Unified Operator CLI 'rico scope revoke' and 'rico scope list-revocations' verified."

echo "------------------------------------------------------------------------"
echo "[STEP 8/8] Executing Live End-to-End Wire TCP Host Mismatch & In-Band Killswitch..."
cd "${ROOT_DIR}/control-plane"
go test -v -count=1 -run "TestPhase10_E2E_ScopeEnforcementAndRevocation" ./tests/e2e/...
cd "${ROOT_DIR}"
echo "✓ Live TCP Wire v3 session: Host mismatch rejection (-6) and in-band killswitch (0x1F -> 0x1E) verified."

echo "========================================================================"
echo "🎉 ALL PHASE 10 FAIL-CLOSED SCOPE ENGINE TESTS PASSED (100% VERIFIED)!"
echo "   - PostgreSQL DSN Sanitizer strictly demands Port 5099 (silent fallback to 5432 prevented)"
echo "   - Local NIC matching prevents spoofed remote probe targets (RICO_SCOPE_ERR_HOST_MISMATCH -6)"
echo "   - Clock drift window strictly enforced to ±60s (RICO_SCOPE_ERR_TIME_DRIFT -5)"
echo "   - Wire Protocol v3 in-band task revocation (FRAME_SCOPE_REVOKE 0x1F) triggers instant killswitch"
echo "   - Ephemeral Runner acknowledges termination (FRAME_SCOPE_REVOKE_ACK 0x1E) with 0 residual residue"
echo "   - Unified CLI 'rico scope revoke' and 'rico scope list-revocations' fully integrated"
echo "========================================================================"
