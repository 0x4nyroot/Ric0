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

log_info "1. Running C Runner reverse tunnel & HTTP CONNECT proxy unit + ASan suite..."
cd "$REPO_ROOT/runner"
make bin/rico-runner bin/test_reverse_tunnel bin/asan_test_reverse_tunnel >/dev/null
./bin/test_reverse_tunnel
./bin/asan_test_reverse_tunnel

log_info "2. Running Go Control Plane reverse gateway, Enterprise SSL-Inspection Proxy & Egress Firewall suite..."
cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestReverseGateway|TestReverseDialer|TestEnterpriseEgress" ./internal/orchestrator/ ./pkg/protocol/ -count=1

log_info "3. Running Cross-Language Go<->C Ephemeral Runner --websocket E2E interop suite..."
go test -v -race -run "TestInterop_LiveWebSocket_CRunner_EndToEnd" ./tests/e2e/ -count=1

log_info "4. Running Multi-Master / Multi-Worker NAT & Enterprise SSL-Inspection Proxy soak suite..."
go test -v -race -run "TestCluster_EnterpriseSSLInspectionProxy_EgressFirewall_NAT_MultiMasterSoak" ./internal/cluster/ -count=1

log_pass "Reverse tunnel, Enterprise SSL-Inspection proxy, Strict Egress Firewall, and Multi-Master NAT mesh verified!"
