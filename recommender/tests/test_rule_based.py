"""
Unit and benchmark tests for RuleBasedAgent baseline.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest
from recommender.gym_env import Rric00ValidationEnv
from recommender.baselines.rule_based import RuleBasedAgent


def test_rule_based_agent_on_single_windows_scenario():
    env = Rric00ValidationEnv()
    obs, info = env.reset(options={"scenario_id": "windows_domain_controller"})
    agent = RuleBasedAgent()

    terminated = False
    verdict = None

    for _ in range(10):
        action = agent.predict(obs)
        obs, reward, terminated, truncated, step_info = env.step(action)
        if terminated:
            verdict = step_info.get("verdict")
            break

    assert terminated is True
    assert verdict == "CONFIRMED"


def test_rule_based_agent_on_ambiguous_honeypot():
    env = Rric00ValidationEnv()
    obs, info = env.reset(options={"scenario_id": "ambiguous_honeypot"})
    agent = RuleBasedAgent()

    # Should observe first, see no services/decoy, then abstain
    obs, reward, terminated, truncated, step_info = env.step(agent.predict(obs))
    if not terminated:
        obs, reward, terminated, truncated, step_info = env.step(agent.predict(obs))

    assert terminated is True
    assert step_info.get("verdict") == "CORRECT_ABSTAIN"


def test_rule_based_evaluation_metrics():
    env = Rric00ValidationEnv()
    agent = RuleBasedAgent()

    metrics = agent.evaluate(env, num_episodes=50)

    assert metrics["invalid_action_rate"] == 0.0
    assert metrics["validation_accuracy"] >= 0.80
    assert metrics["abstention_precision"] == 1.0
    assert metrics["average_trajectory_length"] <= 7.0
    assert metrics["mean_reward"] > 10.0


if __name__ == "__main__":
    pytest.main(["-v", __file__])
