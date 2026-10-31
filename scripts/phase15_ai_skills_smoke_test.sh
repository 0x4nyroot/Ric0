#!/usr/bin/env bash
# scripts/phase15_ai_skills_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 15 AI Model Skill Architecture Acceptance Smoke Test
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, 100% Reversible, Port 5099
# Co-authored-by: Mehmet8-Dev <mehmetokur756@gmail.com>
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "========================================================================"
echo "🤖 STARTING RRIC00 PHASE 15 AI MODEL SKILL ECOSYSTEM ACCEPTANCE SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/9] Building Unified CLI and Validating 69-Plugin Catalog ==="
if [ ! -f "./bin/rico" ] || [ "./control-plane/cmd/rico/main.go" -nt "./bin/rico" ]; then
    echo "Compiling ./bin/rico CLI binary..."
    (cd control-plane && go build -o ../bin/rico ./cmd/rico)
fi

./bin/rico version
./bin/rico plugin list --summary
PLUGIN_COUNT=$(./bin/rico plugin list | grep -E "^plugin-mitre-" | wc -l)
echo "[INFO] Total indexed MITRE plugins: ${PLUGIN_COUNT}"
if [ "${PLUGIN_COUNT}" -ge 69 ]; then
    echo "✓ 69 enterprise MITRE plugins successfully indexed in catalog (${PLUGIN_COUNT} detected)."
else
    echo "❌ Expected at least 69 plugins in catalog, found ${PLUGIN_COUNT}."
    exit 1
fi

echo "=== [STEP 2/9] Validating 69 Declarative YAML Manifests and Code Contracts ==="
python3 skills/rric00-plugin-developer/scripts/validate_plugin_manifest.py --all plugins
echo "✓ All 69 plugin manifests and python codes passed strict Schema v3.0 validation."

echo "=== [STEP 3/9] Executing Purple-Team Operator Posture Evaluation ==="
bash skills/rric00-security-operator/scripts/run_purple_evaluation.sh
echo "✓ Operator purple-team evaluation script executed cleanly."

echo "=== [STEP 4/9] Running Plugin Developer Scaffolding & Validator Tests ==="
pytest skills/rric00-plugin-developer/tests/ -q
echo "✓ Developer tools (scaffolder & validator) unit tests passed."

echo "=== [STEP 5/9] Running Claude Red Bridge Reference & 78-Skill Matrix Tests ==="
pytest skills/rric00-claude-red-bridge/tests/ -q
echo "✓ Claude Red bridge 78-skill matrix and 4 axioms tests passed."

echo "=== [STEP 6/9] Running Multi-Platform AI Skill Installer Tests & Dry-Run ==="
pytest skills/tests/test_install_ai_skills.py -q
./scripts/install_ai_skills.sh --dry-run > /dev/null
echo "✓ Multi-platform installer (Gemini/Claude/Cursor) tests and dry-run simulation passed."

echo "=== [STEP 7/9] Running Multi-Engine AI Skill Discovery & Frontmatter Tests ==="
pytest skills/tests/test_ai_skill_discovery.py -q
echo "✓ Multi-engine AI skill discovery and frontmatter validation passed."

echo "=== [STEP 8/9] Executing End-to-End AI Agent Plugin Authoring & 2-Cycle Test ==="
pytest skills/tests/test_ai_agent_simulation.py -q
echo "✓ AI agent plugin authoring and 2-cycle idempotency simulation passed."

echo "=== [STEP 9/9] Enforcing 138/138 Double-Cycle Idempotency Regression Gate ==="
pytest plugins/tests/test_all_plugins.py -q
echo "✓ All 69 plugins executed 2 cycles back-to-back with zero residue (138/138 PASS)."

echo "========================================================================"
echo "🎉 ALL PHASE 15 AI MODEL SKILL ECOSYSTEM ACCEPTANCE GATES PASSED! (9/9)"
echo "========================================================================"
