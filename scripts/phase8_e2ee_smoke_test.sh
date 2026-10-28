#!/usr/bin/env bash
# ==============================================================================
# Rric00 (Rico) — Phase 8 Wire Protocol v3 E2EE & Attestation Smoke Test
# Strict GEMINI.md Compliance: Fail-Closed, Zero-Residue, 20-byte AAD, Ephemeral Ed25519
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "========================================================================"
echo "🛡️  Rric00 (Rico) — Phase 8 Wire Protocol v3 E2EE Smoke Test Harness"
echo "========================================================================"

cd "${ROOT_DIR}"

echo "[STEP 1/8] Compiling C Runner cryptographic and protocol test binaries..."
make -C runner
test -x runner/bin/test_crypto || { echo "❌ test_crypto missing!"; exit 1; }
test -x runner/bin/test_protocol || { echo "❌ test_protocol missing!"; exit 1; }
test -x runner/bin/test_handshake || { echo "❌ test_handshake missing!"; exit 1; }
test -x runner/bin/test_network || { echo "❌ test_network missing!"; exit 1; }
test -x runner/bin/test_interop_client || { echo "❌ test_interop_client missing!"; exit 1; }
echo "✓ All C runner test harnesses compiled successfully."

echo "------------------------------------------------------------------------"
echo "[STEP 2/8] Executing C Standalone Crypto Test Suite..."
./runner/bin/test_crypto
echo "✓ C Standalone Crypto (X25519, HKDF-salt, 20-byte AAD AEAD, Ephemeral Attestation) passed."

echo "------------------------------------------------------------------------"
echo "[STEP 3/8] Executing RFC 6479 Anti-Replay & Protocol Framing Tests..."
./runner/bin/test_protocol
echo "✓ RFC 6479 64-bit sliding window, modulo 2^32 wraparound & AAD serialization passed."

echo "------------------------------------------------------------------------"
echo "[STEP 4/8] Executing Handshake FSM & MITM Tamper Defense Tests..."
./runner/bin/test_handshake
echo "✓ Mutual X25519 + Ed25519 handshake and MITM tamper defense passed."

echo "------------------------------------------------------------------------"
echo "[STEP 5/8] Executing Network & End-to-End C Integration Tests..."
./runner/bin/test_network
echo "✓ Network session, MITM header tamper rejection & evidence attestation passed."

echo "------------------------------------------------------------------------"
echo "[STEP 6/8] Executing Go Control Plane Protocol Security & AAD Tamper Tests..."
cd "${ROOT_DIR}/control-plane"
go test -v -run "TestFrameHeaderAAD_Poly1305_Authentication|TestSecurity_FrameHeader_BitFlip_TamperMatrix|TestSecurity_ReplayWindow_Enforcement|TestInterop_LiveTCP_CrossLanguage_CRunner" ./pkg/protocol/...
cd "${ROOT_DIR}"
echo "✓ Go Control Plane 20-byte AAD bit-flip tamper matrix & cross-language live TCP passed."

echo "------------------------------------------------------------------------"
echo "[STEP 7/8] Executing End-to-End E2EE Wire Exchange with Ephemeral Attestation..."
cd "${ROOT_DIR}/control-plane"
go test -v -run TestE2E_WireProtocol_E2EE_Attestation_Lifecycle ./tests/e2e/...
cd "${ROOT_DIR}"
echo "✓ End-to-end mutual handshake, 20-byte AAD & ephemeral Ed25519 attestation passed."

echo "------------------------------------------------------------------------"
echo "[STEP 8/8] Executing Memory Safety & Zero Leak Verification..."
./runner/bin/test_asan_comprehensive
./runner/bin/test_valgrind_lifecycle
echo "✓ Memory arena boundary checks and lifecycle zero-leak verified."

echo "========================================================================"
echo "🎉 ALL PHASE 8 WIRE PROTOCOL v3 E2EE SMOKE TESTS PASSED (100% VERIFIED)!"
echo "   - 20-byte Frame Header AAD bound to Poly1305 MAC tag (160-bit tamper proof)"
echo "   - HKDF-SHA256 session key derivation salted with 12-byte client_nonce"
echo "   - Ephemeral Ed25519 evidence attestation signed in C & validated in Go"
echo "   - RFC 6479 64-bit sliding window anti-replay protection enforced"
echo "   - Live cross-language Go Control Plane <-> C Ephemeral Runner 100% verified"
echo "========================================================================"
