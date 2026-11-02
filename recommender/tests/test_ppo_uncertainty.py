"""
Unit tests for Policy Entropy and Uncertainty-Gated Abstention in MaskablePPO Agent.
Adheres strictly to GEMINI.md: 0.0% invalid action rate, fail-closed safety on OOD environments.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest
import torch

from recommender.gym_env import Rric00ValidationEnv
from recommender.rl.actor_critic import MaskableActorCritic
from recommender.rl.ppo_agent import MaskablePPOAgent
from recommender.rl.uncertainty import UncertaintyEstimator
from recommender.spaces import EnvironmentObservation, LifecycleAction, TOTAL_ACTIONS


def test_uncertainty_estimator_metric_bounds():
    estimator = UncertaintyEstimator(abstain_threshold=0.65)
    model = MaskableActorCritic()

    obs = EnvironmentObservation(
        os_family="linux",
        detected_services=["ssh", "http"],
        remaining_uncertainty=0.50,
        scope_valid=True,
    )

    feat = torch.as_tensor(obs.to_feature_vector()).unsqueeze(0)
    mask = torch.as_tensor(obs.action_mask).unsqueeze(0)

    score, metrics = estimator.evaluate_uncertainty(model, feat, mask, obs)

    assert 0.0 <= score <= 1.0
    assert 0.0 <= metrics["normalized_entropy"] <= 1.0
    assert 0.0 <= metrics["ood_score"] <= 1.0
    assert metrics["valid_actions_count"] > 0


def test_uncertainty_estimator_ood_high_score_on_honeypot():
    estimator = UncertaintyEstimator(abstain_threshold=0.60)
    model = MaskableActorCritic()

    # Ambiguous honeypot scenario (darwin, 0 services)
    obs = EnvironmentObservation(
        os_family="darwin",
        detected_services=[],
        remaining_uncertainty=1.0,
        cve_count=0,
        max_cvss=0.0,
        scope_valid=True,
    )

    feat = torch.as_tensor(obs.to_feature_vector()).unsqueeze(0)
    mask = torch.as_tensor(obs.action_mask).unsqueeze(0)

    score, metrics = estimator.evaluate_uncertainty(model, feat, mask, obs)
    assert score >= 0.60, f"Expected high uncertainty for decoy/honeypot, got {score}"
    assert estimator.should_abstain(score) is True


def test_agent_reliably_abstains_on_decoy_scenario():
    """Verify that agent selects ABSTAIN on ambiguous honeypot scenario with 0.0% invalid actions."""
    env = Rric00ValidationEnv()
    agent = MaskablePPOAgent()

    # Run episode on ambiguous honeypot
    env.reset(options={"scenario_id": "ambiguous_honeypot"})
    res = agent.evaluate_episode(env, deterministic=True)

    assert res["scenario_id"] == "ambiguous_honeypot"
    assert res["invalid_actions"] == 0
    assert res["actions"][-1] == LifecycleAction.ABSTAIN.value
    assert res["success"] is True


def test_agent_invalid_action_rate_is_strictly_zero_across_multiple_episodes():
    """Assert invalid action rate is 0.0% across 50 random episodes."""
    env = Rric00ValidationEnv()
    agent = MaskablePPOAgent()

    total_invalid = 0
    total_steps = 0

    for seed in range(50):
        env.reset(seed=seed)
        res = agent.evaluate_episode(env, deterministic=True)
        total_invalid += res["invalid_actions"]
        total_steps += res["steps"]

    assert total_steps > 0
    invalid_rate = (total_invalid / total_steps) * 100.0
    assert invalid_rate == 0.0, f"Expected 0.0% invalid action rate, got {invalid_rate}%"
