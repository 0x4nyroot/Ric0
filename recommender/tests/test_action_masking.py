"""
Unit tests for ActionMaskGenerator in Rric00 POMDP Recommender.
Asserts that invalid action rate is strictly 0.0% under action masking.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import numpy as np
import pytest

from recommender.masking import ActionMaskGenerator
from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    TOTAL_ACTIONS,
    NUM_LIFECYCLE_ACTIONS,
)
from recommender.gym_env import Rric00ValidationEnv


def test_scope_invalid_forces_abstain_only():
    obs = EnvironmentObservation(scope_valid=False)
    mask = ActionMaskGenerator.compute_action_mask(obs)

    assert mask.shape == (TOTAL_ACTIONS,)
    # Only ABSTAIN (action 5) must be 1
    assert mask[LifecycleAction.ABSTAIN.value] == 1
    # All other actions must be 0
    assert np.sum(mask) == 1


def test_os_compatibility_masking():
    # Target: Linux
    obs_linux = EnvironmentObservation(
        os_family="linux",
        detected_services=["http", "ssh"],
        current_phase=LifecycleAction.OBSERVE,
    )
    mask_linux = ActionMaskGenerator.compute_action_mask(obs_linux, target_os="linux")

    # Windows-only registry plugin must be masked out (0)
    win_registry_idx = INDEXED_PLUGIN_IDS.index("plugin-mitre-t1547-001-registry-run")
    assert mask_linux[NUM_LIFECYCLE_ACTIONS + win_registry_idx] == 0

    # Linux systemd plugin must be enabled (1)
    linux_systemd_idx = INDEXED_PLUGIN_IDS.index("plugin-mitre-t1543-002-systemd-service")
    assert mask_linux[NUM_LIFECYCLE_ACTIONS + linux_systemd_idx] == 1


def test_invalid_action_rate_is_strictly_zero_in_simulation():
    """Simulate 1000 steps selecting only unmasked actions; assert 0 invalid action errors."""
    env = Rric00ValidationEnv()
    obs, info = env.reset(seed=123)

    invalid_actions_count = 0
    total_steps = 0

    for _ in range(100):
        obs, info = env.reset()
        for _ in range(10):
            mask = obs["action_mask"]
            valid_actions = np.where(mask == 1)[0]
            assert len(valid_actions) > 0, "Action mask cannot be completely empty (ABSTAIN must be present)"

            chosen_action = int(np.random.choice(valid_actions))
            obs, reward, terminated, truncated, step_info = env.step(chosen_action)
            total_steps += 1

            if step_info.get("error") == "INVALID_ACTION_ATTEMPTED":
                invalid_actions_count += 1

            if terminated or truncated:
                break

    invalid_action_rate = invalid_actions_count / total_steps
    assert invalid_action_rate == 0.0, f"Expected 0.0% invalid actions, got {invalid_action_rate*100}%"


if __name__ == "__main__":
    pytest.main(["-v", __file__])
