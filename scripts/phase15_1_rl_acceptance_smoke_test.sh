#!/usr/bin/env bash
# scripts/phase15_1_rl_acceptance_smoke_test.sh
# =============================================================================
# Rric00 (Rico) - Phase 15.1 Multi-Step POMDP RL Architecture Acceptance Smoke Test
# GEMINI.md Compliance: Fail-Closed, Zero-Residue, Port 5099, Action Masking
# Co-authored-by: 0x4nyroot <sefakocyigit10@gmail.com>
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "========================================================================"
echo "🎯 STARTING RRIC00 PHASE 15.1 POLICY-ENFORCED RL & BENCHMARK SMOKE TEST"
echo "========================================================================"

echo "=== [STEP 1/11] Verifying POMDP Observation & Action Spaces ==="
pytest recommender/tests/test_spaces.py -q
echo "✓ POMDP observation vector (36-dim) and action lifecycle (75-dim) verified."

echo "=== [STEP 2/11] Verifying Local Versioned Threat Intelligence Store ==="
pytest recommender/tests/test_intel.py -q
echo "✓ Deterministic offline SQLite CVE & EPSS lookups verified."

echo "=== [STEP 3/11] Verifying Gymnasium Validation Environment (Rric00ValidationEnv) ==="
pytest recommender/tests/test_gym_env.py -q
echo "✓ Rric00ValidationEnv-v0 reset, state transitions, and step mechanics passed."

echo "=== [STEP 4/11] Asserting 0.0% Invalid Action Rate Under Action Masking ==="
pytest recommender/tests/test_action_masking.py -q
echo "✓ Action masking strictly enforces 0.0% invalid action execution."

echo "=== [STEP 5/11] Evaluating Rule-Based Heuristic Baseline Agent ==="
pytest recommender/tests/test_rule_based.py -q
echo "✓ Rule-Based heuristic agent evaluated on synthetic enterprise topologies."

echo "=== [STEP 6/11] Evaluating Single-Step Contextual Bandit Baseline ==="
pytest recommender/tests/test_contextual_bandit.py -q
echo "✓ Contextual Bandit LinUCB rank-1 Sherman-Morrison agent evaluated."

echo "=== [STEP 7/11] Verifying PyTorch MaskableActorCritic & Rollout Buffer (GAE) ==="
pytest recommender/tests/test_ppo_network.py -q
echo "✓ PyTorch actor-critic network and GAE rollout buffer verified."

echo "=== [STEP 8/11] Verifying Policy Entropy & Fail-Closed Abstention Gates ==="
pytest recommender/tests/test_ppo_uncertainty.py -q
echo "✓ Uncertainty-gated abstention reliably handles out-of-distribution targets."

echo "=== [STEP 9/11] Verifying Offline Training Loop & Checkpoint Serialization ==="
pytest recommender/tests/test_ppo_training.py -q
echo "✓ Training loss computation, optimization, and checkpoint round-trip passed."

echo "=== [STEP 10/11] Executing Tri-Model Benchmark Harness (50 Holdout Topologies) ==="
pytest recommender/tests/test_benchmark_harness.py -q
python3 recommender/benchmark_harness.py --episodes 50
echo "✓ 7 core metrics evaluated; Empirical Superiority Gate passed."

echo "=== [STEP 11/11] Enforcing Port 5099 & Ed25519 Signed ExecutionIntent ==="
pytest recommender/tests/test_intent.py -q
echo "✓ Mandatory PostgreSQL Port 5099 verified; tampered/unapproved intents rejected fail-closed."

echo "========================================================================"
echo "🎉 ALL PHASE 15.1 RL POLICY & BENCHMARK ACCEPTANCE GATES PASSED! (11/11)"
echo "========================================================================"
