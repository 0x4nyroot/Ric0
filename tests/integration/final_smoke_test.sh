#!/usr/bin/env bash
# ==============================================================================
# Rric00 Phase 6 — Final Comprehensive End-to-End Smoke Test & KPI Gate
#
# Executes full-lifecycle verification across all Phase 1-6 subsystems:
# C Ephemeral Runner, Go Control Plane, PostgreSQL 5099, Wire Protocol v3,
# Python Plugin Suite, Chaos Resilience, STRIDE Threat Model & KPI Gatekeeper.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "================================================================="
echo "  Rric00 (Rico) - Phase 6 Final E2E Smoke Test & KPI Validation"
echo "================================================================="

cd "$REPO_ROOT"

# Stage 1: C Runner Comprehensive Verification
echo -e "\n[STAGE 1/6] Running C Ephemeral Runner Test Suite & Benchmarks..."
make -C runner test
make -C runner benchmark

# Stage 2: Go Control Plane Units, Race Detector & Chaos
echo -e "\n[STAGE 2/6] Running Go Control Plane Race Detector & Chaos Suites..."
cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestChaos_PostgreSQL5099" ./internal/orchestrator/
go test -v -race -run "TestProfilingRoutes" ./cmd/rico-server/

# Stage 3: Python Plugins Full Regression & Security
echo -e "\n[STAGE 3/6] Running Python MITRE Plugin Regression & Sandbox Tests..."
cd "$REPO_ROOT"
pytest -q plugins/tests/test_regression_all_plugins.py
pytest -q plugins/tests/test_sandbox_security.py plugins/tests/test_sandbox_escape.py

# Stage 4: Chaos Network & Crash Resilience
echo -e "\n[STAGE 4/6] Running Chaos Network & Runner Crash Resilience..."
bash tests/integration/chaos_network_test.sh

# Stage 5: Threat Model & Port 5099 Enforcement
echo -e "\n[STAGE 5/6] Running THREAT_MODEL.md STRIDE Matrix & Port Audit..."
bash tests/security/test_threat_model_validation.sh

# Stage 6: KPI Validator Gatekeeper
echo -e "\n[STAGE 6/6] Executing Automated KPI Validation Gatekeeper..."
python3 tests/integration/kpi_validator.py

echo -e "\n================================================================="
echo "  🎉 PHASE 6 FINAL COMPREHENSIVE SMOKE TEST PASSED SUCCESSFULLY!"
echo "  All 20 atomic milestones verified under strict GEMINI.md rules."
echo "================================================================="
