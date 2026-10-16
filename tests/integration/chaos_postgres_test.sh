#!/usr/bin/env bash
# ==============================================================================
# Rric00 Phase 6 — PostgreSQL 5099 Fault Injection Chaos Test Runner
#
# Simulates database network partitions, connection pool exhaustion,
# and verifies fail-closed refusal and orphan recovery.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "================================================================="
echo "  Rric00 Phase 6: PostgreSQL 5099 Fault Injection & Resilience"
echo "================================================================="

cd "$REPO_ROOT/control-plane"
go test -v -race -run "TestChaos_PostgreSQL5099" ./internal/orchestrator/

echo "================================================================="
echo "  ✓ PostgreSQL 5099 Fault Injection Chaos Suite Successfully Passed!"
echo "================================================================="
