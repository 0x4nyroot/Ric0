"""
Unit tests for MaskablePPOTrainer and Checkpoint Management.
Adheres strictly to GEMINI.md: Deterministic training, weight serialization integrity.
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
from recommender.rl.trainer import MaskablePPOTrainer, PPOConfig


def test_ppo_trainer_single_update(tmp_path):
    cfg = PPOConfig(
        learning_rate=1e-3,
        n_steps=32,
        batch_size=16,
        n_epochs=2,
        checkpoint_dir=str(tmp_path),
    )
    env = Rric00ValidationEnv(max_steps=10)
    trainer = MaskablePPOTrainer(env=env, config=cfg)

    stats = trainer.train_step()

    assert "policy_loss" in stats
    assert "value_loss" in stats
    assert "entropy" in stats
    assert not torch.isnan(torch.tensor(stats["policy_loss"]))
    assert not torch.isnan(torch.tensor(stats["value_loss"]))
    assert trainer.global_step == 32


def test_checkpoint_save_and_load(tmp_path):
    cfg = PPOConfig(
        n_steps=32,
        checkpoint_dir=str(tmp_path),
    )
    trainer1 = MaskablePPOTrainer(config=cfg)
    trainer1.train_step()

    ckpt_file = os.path.join(str(tmp_path), "test_ckpt.pt")
    saved_path = trainer1.save_checkpoint(filepath=ckpt_file)
    assert os.path.exists(saved_path)

    trainer2 = MaskablePPOTrainer(config=cfg)
    trainer2.load_checkpoint(saved_path)

    # Assert weights match exactly
    for p1, p2 in zip(trainer1.model.parameters(), trainer2.model.parameters()):
        assert torch.equal(p1, p2)
