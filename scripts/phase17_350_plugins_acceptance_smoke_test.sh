#!/usr/bin/env bash
# scripts/phase17_350_plugins_acceptance_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 17 System Integration, Recommender Scaling (350 Plugins / 356 Actions),
# Control Plane CLI & Full Regression Acceptance Smoke Test
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, 100% Reversible, Strict Port 5099
# Co-authored-by: 0x4nyroot <sefakocyigit10@gmail.com>
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

echo "========================================================================"
echo "🛡️  STARTING RRIC00 PHASE 17 UNIFIED 350-PLUGIN ACCEPTANCE SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/8] Compiling Control Plane CLI Binary (./bin/rico) ==="
mkdir -p bin
(cd control-plane && go build -o ../bin/rico ./cmd/rico)
./bin/rico version
echo "✓ ./bin/rico CLI binary compiled successfully."

echo "=== [STEP 2/8] Validating 350-Plugin Unified Catalog via Control Plane CLI ==="
./bin/rico plugin list --summary
SUMMARY_LINE=$(./bin/rico plugin list --summary)
echo "$SUMMARY_LINE"
if echo "$SUMMARY_LINE" | grep -q "350 total plugins (Baseline: 19, Phase 14A: 25, Phase 14B: 25, Phase 16: 81, Phase 17: 200)"; then
    echo "✓ Exact 350 unified catalog distribution verified (Baseline: 19, 14A: 25, 14B: 25, 16: 81, 17: 200)."
else
    echo "❌ Unexpected catalog summary distribution: $SUMMARY_LINE"
    exit 1
fi

echo "=== [STEP 3/8] Running Control Plane Go Unit & CLI Catalog Tests ==="
(cd control-plane && go test -v ./internal/manifest/... ./internal/pluginengine/... ./cmd/rico/ -run TestPluginCommand)
echo "✓ Control plane catalog Go tests passed."

echo "=== [STEP 4/8] Validating Recommender Spaces Scaling (350 Plugins / 356 Actions) ==="
pytest recommender/tests/test_spaces.py -v
echo "✓ POMDP space scaled: NUM_PLUGINS == 350, TOTAL_ACTIONS == 356."

echo "=== [STEP 5/8] Verifying Recommender MaskableActorCritic & PPO Network Integrity ==="
pytest recommender/tests/test_ppo_network.py recommender/tests/test_ppo_uncertainty.py -v
echo "✓ Actor-Critic network and uncertainty evaluation operate cleanly with 356 actions."

echo "=== [STEP 6/8] Running Complete Recommender RL & Benchmark Suite ==="
pytest recommender/tests/ -q
echo "✓ All recommender suite tests passed."

echo "=== [STEP 7/8] Verifying Database Migration 006 (Port 5099 Compliance) ==="
MIGRATION_FILE="deployments/migrations/006_phase17_350_plugins_catalog.up.sql"
if [ ! -f "$MIGRATION_FILE" ]; then
    echo "❌ Migration file $MIGRATION_FILE not found!"
    exit 1
fi
grep -q "5099" "$MIGRATION_FILE" || {
    echo "❌ Strict Port 5099 compliance header missing from migration file!"
    exit 1
}
INSERT_COUNT=$(grep -c "INSERT INTO plugins" "$MIGRATION_FILE")
echo "[INFO] Migration registers $INSERT_COUNT new plugins into PostgreSQL catalog (Port 5099)."
if [ "$INSERT_COUNT" -eq 200 ]; then
    echo "✓ Exact 200 Phase 17 plugins registered in migration 006."
else
    echo "❌ Expected 200 plugin inserts in migration 006, found $INSERT_COUNT"
    exit 1
fi

echo "=== [STEP 8/8] Executing All 350 Plugins Full Lifecycle & Idempotency Gate (700 Runs) ==="
pytest plugins/tests/test_all_plugins.py -q
echo "✓ All 350 plugins successfully executed 2 cycles back-to-back (700/700 PASS) with zero residue."

echo "========================================================================"
echo "🎉 ALL PHASE 17 UNIFIED 350-PLUGIN / 356-ACTION ACCEPTANCE GATES PASSED! (8/8)"
echo "========================================================================"
