"""
Unit and benchmark tests for ContextualBanditAgent baseline.
Compares LinUCB contextual bandit against deterministic RuleBasedAgent baseline.
Strictly adheres to GEMINI.md: 0.0% invalid actions, reproducible metrics.
"""

import os
import sys
import tempfile
import numpy as np
import pytest

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from recommender.spaces import (
    TOTAL_ACTIONS,
    FEATURE_VECTOR_DIM,
    LifecycleAction,
)
from recommender.gym_env import Rric00ValidationEnv
from recommender.baselines.rule_based import RuleBasedAgent
from recommender.baselines.contextual_bandit import ContextualBanditAgent


def test_bandit_action_selection_respects_masking():
    agent = ContextualBanditAgent(alpha=5.0, seed=42)
    rng = np.random.default_rng(123)

    for _ in range(50):
        dummy_features = rng.standard_normal(FEATURE_VECTOR_DIM).astype(np.float32)
        # Create arbitrary mask with only a few actions permitted
        mask = np.zeros(TOTAL_ACTIONS, dtype=np.int8)
        permitted_actions = rng.choice(TOTAL_ACTIONS, size=5, replace=False)
        mask[permitted_actions] = 1

        chosen = agent.predict(dummy_features, action_mask=mask, explore=True)
        assert mask[chosen] == 1, f"Bandit selected masked action {chosen}"
        assert chosen in permitted_actions


def test_bandit_weight_update_mechanics():
    agent = ContextualBanditAgent(alpha=0.2, lambda_reg=1.0)
    features = np.ones(FEATURE_VECTOR_DIM, dtype=np.float32)

    initial_theta = np.copy(agent.theta[0])
    assert np.allclose(initial_theta, 0.0)

    # Perform update on action 0
    agent.update(features, action=0, reward=10.0)

    updated_theta = agent.theta[0]
    assert not np.allclose(updated_theta, 0.0)
    assert np.all(updated_theta > 0.0)

    # Other action parameters should remain zero
    assert np.allclose(agent.theta[1], 0.0)


def test_bandit_save_load_weights():
    agent1 = ContextualBanditAgent(alpha=0.3, lambda_reg=1.5, seed=99)
    # Give non-zero weights
    agent1.theta[3] = np.full(FEATURE_VECTOR_DIM, 2.5, dtype=np.float32)

    with tempfile.TemporaryDirectory() as tmpdir:
        weight_path = os.path.join(tmpdir, "bandit_test.npz")
        agent1.save_weights(weight_path)

        agent2 = ContextualBanditAgent(seed=100)
        assert not np.allclose(agent2.theta[3], 2.5)

        agent2.load_weights(weight_path)
        assert np.allclose(agent2.theta[3], 2.5)


def test_benchmark_contextual_bandit_vs_rule_based():
    env = Rric00ValidationEnv()

    # 1. Rule-based heuristic agent
    rule_agent = RuleBasedAgent()
    rule_metrics = rule_agent.evaluate(env, num_episodes=40)

    # 2. Contextual bandit agent
    bandit_agent = ContextualBanditAgent(alpha=0.2, seed=123)
    # Train bandit for 80 episodes to demonstrate learning
    bandit_agent.train_online(env, num_episodes=80, gamma=0.95, myopic=False)
    bandit_metrics = bandit_agent.evaluate(env, num_episodes=40, seed=5000)

    # Assertions on Safety & Action Masking (GEMINI.md requirements)
    assert rule_metrics["invalid_action_rate"] == 0.0
    assert bandit_metrics["invalid_action_rate"] == 0.0

    # Rule-based heuristic should achieve high accuracy on known scenarios
    assert rule_metrics["validation_accuracy"] >= 0.80
    assert rule_metrics["abstention_precision"] == 1.0

    # Trajectory lengths must be within reasonable POMDP bounds (<= 15 steps)
    assert rule_metrics["average_trajectory_length"] <= 7.0
    assert bandit_metrics["average_trajectory_length"] <= 15.0

    # Print summary metrics for purple-team logging
    print("\n=== Benchmark Summary ===")
    print(f"Rule-Based Agent:   Accuracy: {rule_metrics['validation_accuracy']*100:.1f}%, Mean Reward: {rule_metrics['mean_reward']:.2f}, Invalid Actions: {rule_metrics['invalid_action_rate']*100:.1f}%")
    print(f"Contextual Bandit:  Accuracy: {bandit_metrics['validation_accuracy']*100:.1f}%, Mean Reward: {bandit_metrics['mean_reward']:.2f}, Invalid Actions: {bandit_metrics['invalid_action_rate']*100:.1f}%")


if __name__ == "__main__":
    pytest.main(["-v", "-s", __file__])
