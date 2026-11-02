"""
Unit Tests for PyTorch MaskablePPO Actor-Critic and Rollout Buffer.
Adheres strictly to GEMINI.md: Deterministic validation, exact metrics, 0.0% invalid actions.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import numpy as np
import pytest
import torch

from recommender.rl.actor_critic import MaskableActorCritic
from recommender.rl.rollout_buffer import RolloutBuffer
from recommender.spaces import FEATURE_VECTOR_DIM, TOTAL_ACTIONS, LifecycleAction


def test_actor_critic_shapes_and_masking():
    net = MaskableActorCritic(feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS)
    batch_size = 8
    features = torch.randn(batch_size, FEATURE_VECTOR_DIM)

    # Allow only action 5 (ABSTAIN) and action 10
    action_mask = torch.zeros(batch_size, TOTAL_ACTIONS, dtype=torch.int8)
    action_mask[:, 5] = 1
    action_mask[:, 10] = 1

    actions, log_probs, entropy, values = net.get_action_and_value(features, action_mask, deterministic=False)

    assert actions.shape == (batch_size,)
    assert log_probs.shape == (batch_size,)
    assert entropy.shape == (batch_size,)
    assert values.shape == (batch_size,)

    # Verify that sampled actions are strictly in allowed set {5, 10}
    for a in actions.tolist():
        assert a in (5, 10), f"Sampled masked-out action: {a}"


def test_deterministic_action_selection():
    net = MaskableActorCritic(feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS)
    features = torch.randn(2, FEATURE_VECTOR_DIM)

    # Force action 5 as only valid action
    action_mask = torch.zeros(2, TOTAL_ACTIONS, dtype=torch.int8)
    action_mask[:, LifecycleAction.ABSTAIN.value] = 1

    actions, _, _, _ = net.get_action_and_value(features, action_mask, deterministic=True)
    assert actions[0].item() == LifecycleAction.ABSTAIN.value
    assert actions[1].item() == LifecycleAction.ABSTAIN.value


def test_rollout_buffer_gae_computation():
    buffer_size = 10
    buf = RolloutBuffer(buffer_size=buffer_size, feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS)

    # Populate buffer with 10 dummy steps
    for step in range(buffer_size):
        feat = np.random.randn(FEATURE_VECTOR_DIM).astype(np.float32)
        mask = np.ones(TOTAL_ACTIONS, dtype=np.int8)
        reward = 1.0 if step < buffer_size - 1 else 10.0
        val = 0.5 * step
        log_prob = -0.693
        done = (step == buffer_size - 1)
        buf.add(feat, mask, action=0, reward=reward, value=val, log_prob=log_prob, done=done)

    assert buf.pos == buffer_size
    assert buf.full is True

    # Compute GAE
    buf.compute_returns_and_advantages(last_value=0.0, last_done=True, gamma=0.99, gae_lambda=0.95)

    # Advantages and returns must be populated
    assert not np.isnan(buf.advantages).any()
    assert not np.isnan(buf.returns).any()
    assert buf.returns[-1] == pytest.approx(10.0, rel=1e-3)

    # Check mini-batch generation
    batches = list(buf.get_batches(batch_size=4))
    assert len(batches) == 3  # 4 + 4 + 2
    b_feat, b_mask, b_act, b_lp, b_adv, b_ret, b_val = batches[0]
    assert b_feat.shape == (4, FEATURE_VECTOR_DIM)
    assert b_mask.shape == (4, TOTAL_ACTIONS)
    assert b_act.shape == (4,)
