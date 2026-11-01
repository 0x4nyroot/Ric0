"""
Unit tests for Rric00ValidationEnv-v0 Gymnasium simulation environment.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import gymnasium as gym
import numpy as np
import pytest

from recommender.gym_env import Rric00ValidationEnv, SCENARIO_PROFILES
from recommender.spaces import LifecycleAction, INDEXED_PLUGIN_IDS, TOTAL_ACTIONS, NUM_LIFECYCLE_ACTIONS


def test_gym_make_and_spaces():
    env = gym.make("Rric00ValidationEnv-v0")
    assert env is not None
    assert env.action_space.n == TOTAL_ACTIONS
    assert "features" in env.observation_space.spaces
    assert "action_mask" in env.observation_space.spaces


def test_env_reset():
    env = Rric00ValidationEnv()
    obs, info = env.reset(seed=42, options={"scenario_id": "windows_domain_controller"})

    assert "scenario_id" in info
    assert info["scenario_id"] == "windows_domain_controller"

    assert isinstance(obs["features"], np.ndarray)
    assert obs["features"].shape == (36,)
    assert isinstance(obs["action_mask"], np.ndarray)
    assert obs["action_mask"].shape == (TOTAL_ACTIONS,)
    # Initial mask should allow OBSERVE and ABSTAIN
    assert obs["action_mask"][LifecycleAction.OBSERVE.value] == 1
    assert obs["action_mask"][LifecycleAction.ABSTAIN.value] == 1


def test_full_valid_trajectory():
    env = Rric00ValidationEnv()
    obs, info = env.reset(options={"scenario_id": "windows_domain_controller"})

    # 1. Action: OBSERVE
    obs, reward, terminated, truncated, info = env.step(LifecycleAction.OBSERVE.value)
    assert not terminated
    assert reward > 0
    assert "smb" in info["observed_services"]

    # 2. Action: Select matching plugin (plugin-mitre-t1558-003-kerberoast-canary)
    plugin_name = "plugin-mitre-t1558-003-kerberoast-canary"
    plugin_idx = INDEXED_PLUGIN_IDS.index(plugin_name)
    action_plugin = NUM_LIFECYCLE_ACTIONS + plugin_idx

    obs, reward, terminated, truncated, info = env.step(action_plugin)
    assert not terminated
    assert info["selected_plugin"] == plugin_name

    # 3. Action: VALIDATE_PRECONDITIONS
    obs, reward, terminated, truncated, info = env.step(LifecycleAction.VALIDATE_PRECONDITIONS.value)
    assert not terminated
    assert info["precheck"] == "PASSED"
    assert reward > 0

    # 4. Action: RUN_APPROVED_CHECK
    obs, reward, terminated, truncated, info = env.step(LifecycleAction.RUN_APPROVED_CHECK.value)
    assert not terminated
    assert info["check_status"] == "HIGH_FIDELITY_HIT"
    assert reward >= 5.0

    # 5. Action: COLLECT_EVIDENCE
    obs, reward, terminated, truncated, info = env.step(LifecycleAction.COLLECT_EVIDENCE.value)
    assert not terminated
    assert info["evidence_collected"] is True

    # 6. Action: VERIFY_EVIDENCE
    obs, reward, terminated, truncated, info = env.step(LifecycleAction.VERIFY_EVIDENCE.value)
    assert terminated is True
    assert info["verdict"] == "CONFIRMED"
    assert reward >= 15.0


def test_abstain_on_honeypot():
    env = Rric00ValidationEnv()
    obs, info = env.reset(options={"scenario_id": "ambiguous_honeypot"})

    # Agent abstains immediately
    obs, reward, terminated, truncated, info = env.step(LifecycleAction.ABSTAIN.value)
    assert terminated is True
    assert info["verdict"] == "CORRECT_ABSTAIN"
    assert reward == 10.0


def test_truncation_on_max_steps():
    env = Rric00ValidationEnv(max_steps=3)
    env.reset()
    for _ in range(3):
        obs, reward, terminated, truncated, info = env.step(LifecycleAction.OBSERVE.value)

    assert truncated is True


if __name__ == "__main__":
    pytest.main(["-v", __file__])
