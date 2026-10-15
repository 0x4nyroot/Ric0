#!/usr/bin/env bash
set -euo pipefail

echo "=========================================================="
echo "🎯 Rric00 Faz 5: End-to-End Plugin Integration Test Suite"
echo "=========================================================="

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "[1/4] Running Python Validation SDK and MITRE Plugin Tests..."
cd "${PROJECT_ROOT}"
for pdir in plugins/discovery/* plugins/execution/* plugins/defense_evasion/* plugins/tests; do
    if [ -d "$pdir" ]; then
        python3 -m pytest -q "$pdir"
    fi
done

echo "[2/4] Running C Ephemeral Runner Python & Cleanup Tests..."
cd "${PROJECT_ROOT}/runner"
make test

echo "[3/4] Running Go Control Plane Plugin Engine & Pipeline Tests..."
cd "${PROJECT_ROOT}/control-plane"
go test -v -race ./internal/pluginengine/... ./internal/manifest/... ./cmd/rico-server/...

echo "[4/4] Running Go Control Plane Live TCP E2E Plugin Pipeline Test..."
cd "${PROJECT_ROOT}/control-plane"
go test -v -race -run "TestE2E_PluginExecution_LiveTCP_WithWORMChaining" ./internal/orchestrator/...

echo "=========================================================="
echo "✅ All Faz 5 End-to-End Plugin Tests Passed 100% Cleanly!"
echo "=========================================================="
