#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 04: Reverse Tunnel & Egress Proxy Mesh Test
#
# Validates:
#   - Reverse connection establishment from isolated target to Control Plane
#   - HTTP CONNECT proxy encapsulation via Squid proxy
#   - RFC 6455 WebSocket framing fallback on port 443/8080
#   - Bidirectional mTLS Wire Protocol v3 message exchange
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 04: REVERSE TUNNEL & EGRESS PROXY MESH"

log_info "1. Running C Runner reverse tunnel & proxy unit suite..."
cd "$REPO_ROOT/runner"
./bin/test_reverse_tunnel

log_info "2. Running Go Control Plane reverse gateway & proxy integration suite..."
cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestReverseGateway|TestReverseDialer" ./internal/orchestrator/ ./pkg/protocol/ -count=1

log_pass "Reverse tunnel, HTTP CONNECT proxy, and WebSocket mesh successfully verified!"
