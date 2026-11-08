"""
Unit tests for Tri-Model Comparative Benchmark Harness.
Adheres strictly to GEMINI.md: Engineering Honesty, Zero Residue, 0.0% Invalid Actions.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest

from recommender.benchmark_harness import TriModelBenchmarkHarness


def test_benchmark_harness_initialization():
    harness = TriModelBenchmarkHarness()
    assert harness.rule_based is not None
    assert harness.bandit is not None
    assert harness.ppo is not None


def test_benchmark_evaluation_7_metrics():
    """Run benchmark across holdout enterprise topologies and assert 7 core metrics."""
    harness = TriModelBenchmarkHarness()
    summary = harness.run_benchmark(num_episodes=50)

    results = summary["results"]
    assert "rule_based" in results
    assert "contextual_bandit" in results
    assert "maskable_ppo" in results

    rb = results["rule_based"]
    cb = results["contextual_bandit"]
    ppo = results["maskable_ppo"]

    # 1. Zero Invalid Action Rate Enforcement
    assert rb["invalid_action_rate_pct"] == 0.0, "Rule-based invalid action rate must be 0.0%"
    assert cb["invalid_action_rate_pct"] == 0.0, "Bandit invalid action rate must be 0.0%"
    assert ppo["invalid_action_rate_pct"] == 0.0, "PPO invalid action rate must be 0.0%"

    # 2. Validation Accuracy Target (>= 95.0%)
    assert ppo["validation_accuracy_pct"] >= 95.0, f"PPO accuracy below 95%: {ppo['validation_accuracy_pct']}%"

    # 3. Trajectory Length Efficiency (PPO must be <= Rule-Based)
    assert ppo["average_trajectory_length"] <= rb["average_trajectory_length"]

    # 4. Abstention Precision (>= 95.0%)
    assert ppo["abstention_precision_pct"] >= 95.0

    # 5. Precheck Failure Rate (< 2.0%)
    assert ppo["precheck_failure_rate_pct"] < 2.0

    # 6. Operational Overhead Latency (< 50.0 ms)
    assert ppo["operational_overhead_ms"] < 50.0

    # 7. Empirical Superiority Gate
    assert summary["empirical_superiority_gate_passed"] is True


def test_benchmark_format_markdown_table():
    harness = TriModelBenchmarkHarness()
    summary = harness.run_benchmark(num_episodes=20)
    table = harness.format_markdown_table(summary)

    assert "### 📊 Rric00 Phase 15.1 Karşılaştırmalı Model Değerlendirme Tablosu" in table
    assert "Model A (Rule-Based)" in table
    assert "Model B (Contextual Bandit)" in table
    assert "Model C (MaskablePPO)" in table
    assert "Ampirik Üstünlük Kapısı (Empirical Superiority Gate)" in table
