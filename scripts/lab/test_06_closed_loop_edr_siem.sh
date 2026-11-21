#!/usr/bin/env bash
# ==============================================================================
# Rric00 Prod-Grade Test Suite 06: Closed-Loop EDR & SIEM Ingestion Verification
#
# Verifies:
#   - Closed-loop correlation across CrowdStrike Falcon, Defender, Splunk, Simulated
#   - Deterministic matching between MITRE validation technique and EDR Alert ID
#   - Database persistence of detection records in PostgreSQL (Port 5099)
#   - REST API /api/v1/validations/{id}/detection query endpoints
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

log_section "PROD-GRADE TEST 06: CLOSED-LOOP EDR & SIEM CORRELATION ENGINE"

make -C "$REPO_ROOT/runner" bin/rico-runner bin/test_hal_windows_mock >/dev/null

cd "$REPO_ROOT/control-plane"

log_info "1. Running Detection Engine unit and integration tests..."
go test -v -race ./internal/detection/... -count=1

log_info "2. Running API detection correlation endpoint tests..."
go test -v -race -run "TestDetectionAPI" ./cmd/rico-server/ -count=1

log_pass "Closed-loop EDR/SIEM telemetry correlation successfully verified!"
