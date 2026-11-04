"""
Unit tests for Conservative Q-Learning (CQL) and Offline Replay Buffer.
Conforms strictly to GEMINI.md: Mathematical precision, 0.0% invalid actions, reproducible testing.
"""

from __future__ import annotations

import os
import tempfile
import pytest
import numpy as np
import torch

from recommender.rl.cql import (
    OfflineReplayBuffer,
    MaskedDoubleQNetwork,
    ConservativeQLearner,
)
from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    TOTAL_ACTIONS,
    FEATURE_VECTOR_DIM,
)


def test_offline_replay_buffer_basic():
    buffer = OfflineReplayBuffer(capacity=100, feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS)
    assert buffer.size == 0

    f1 = np.ones(FEATURE_VECTOR_DIM, dtype=np.float32)
    m1 = np.ones(TOTAL_ACTIONS, dtype=np.int8)
    f2 = np.zeros(FEATURE_VECTOR_DIM, dtype=np.float32)
    m2 = np.ones(TOTAL_ACTIONS, dtype=np.int8)

    for i in range(10):
        buffer.add(f1, m1, action=i, reward=float(i), next_features=f2, next_action_mask=m2, done=(i % 3 == 0))

    assert buffer.size == 10

    batch = buffer.sample(batch_size=4)
    assert batch["features"].shape == (4, FEATURE_VECTOR_DIM)
    assert batch["action_masks"].shape == (4, TOTAL_ACTIONS)
    assert batch["actions"].shape == (4,)
    assert batch["rewards"].shape == (4,)
    assert batch["next_features"].shape == (4, FEATURE_VECTOR_DIM)
    assert batch["dones"].shape == (4,)


def test_offline_replay_buffer_from_audit_ledger():
    buffer = OfflineReplayBuffer(capacity=50)

    ledger_entries = [
        {
            "task_id": "task-001",
            "plugin_id": "plugin-mitre-t1059-004-unix-shell",
            "target_os": "linux",
            "detected_services": ["http", "ssh"],
            "exit_code": 0,
            "duration_ms": 125.0,
        },
        {
            "task_id": "task-002",
            "plugin_id": "plugin-mitre-t1558-003-kerberoast-canary",
            "target_os": "windows",
            "detected_services": ["kerberos", "ldap"],
            "exit_code": 1,
            "duration_ms": 450.0,
        },
        {
            "task_id": "task-003",
            "plugin_id": "non-existent-plugin-should-skip",
            "exit_code": 0,
        },
    ]

    ingested = buffer.from_audit_ledger(ledger_entries)
    assert ingested == 2
    assert buffer.size == 2

    # Check that success reward is positive and failure reward is negative
    assert buffer.rewards[0] > 0.0
    assert buffer.rewards[1] < 0.0


def test_offline_buffer_save_load_npz():
    buffer = OfflineReplayBuffer(capacity=20)
    for i in range(5):
        buffer.add(
            features=np.full(FEATURE_VECTOR_DIM, i, dtype=np.float32),
            action_mask=np.ones(TOTAL_ACTIONS, dtype=np.int8),
            action=i,
            reward=float(i),
            next_features=np.full(FEATURE_VECTOR_DIM, i + 1, dtype=np.float32),
            next_action_mask=np.ones(TOTAL_ACTIONS, dtype=np.int8),
            done=False,
        )

    with tempfile.NamedTemporaryFile(suffix=".npz", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        buffer.save_npz(tmp_path)
        new_buffer = OfflineReplayBuffer(capacity=20)
        new_buffer.load_npz(tmp_path)

        assert new_buffer.size == 5
        assert np.array_equal(new_buffer.actions[:5], np.arange(5))
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def test_masked_double_q_network():
    net = MaskedDoubleQNetwork(feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS)
    batch_size = 4
    x = torch.randn(batch_size, FEATURE_VECTOR_DIM)
    q1, q2 = net(x)

    assert q1.shape == (batch_size, TOTAL_ACTIONS)
    assert q2.shape == (batch_size, TOTAL_ACTIONS)

    # Test masking
    mask = torch.ones(batch_size, TOTAL_ACTIONS, dtype=torch.int8)
    mask[:, 5] = 0  # Mask action 5
    masked_q1 = net.mask_q_values(q1, mask)
    assert torch.all(masked_q1[:, 5] == -1e8)


def test_conservative_q_learner_train_step():
    learner = ConservativeQLearner(
        feature_dim=FEATURE_VECTOR_DIM,
        total_actions=TOTAL_ACTIONS,
        hidden_dim=64,
        cql_alpha=1.0,
        lr=1e-3,
    )

    batch_size = 8
    batch = {
        "features": torch.randn(batch_size, FEATURE_VECTOR_DIM),
        "action_masks": torch.ones(batch_size, TOTAL_ACTIONS, dtype=torch.int8),
        "actions": torch.randint(0, TOTAL_ACTIONS, (batch_size,)),
        "rewards": torch.randn(batch_size),
        "next_features": torch.randn(batch_size, FEATURE_VECTOR_DIM),
        "next_action_masks": torch.ones(batch_size, TOTAL_ACTIONS, dtype=torch.int8),
        "dones": torch.zeros(batch_size),
    }

    metrics = learner.train_step(batch)
    assert "total_loss" in metrics
    assert "td_loss" in metrics
    assert "cql_loss" in metrics
    assert not np.isnan(metrics["total_loss"])


def test_cql_action_selection_fail_closed():
    learner = ConservativeQLearner(
        feature_dim=FEATURE_VECTOR_DIM,
        total_actions=TOTAL_ACTIONS,
        hidden_dim=64,
    )

    obs = EnvironmentObservation()
    # Mask out all actions except ABSTAIN (action 5)
    obs.action_mask = np.zeros(TOTAL_ACTIONS, dtype=np.int8)
    obs.action_mask[LifecycleAction.ABSTAIN.value] = 1

    action = learner.select_action(obs, deterministic=True)
    assert action == LifecycleAction.ABSTAIN.value
