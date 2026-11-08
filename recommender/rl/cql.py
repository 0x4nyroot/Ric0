"""
Conservative Q-Learning (CQL) and Offline Replay Buffer for Rric00 Validation Engine.
Enforces fail-closed action masking and regularizes out-of-distribution action overestimation
on historical audit ledger validation evidence.
Conforms strictly to GEMINI.md: Mathematical precision, 0.0% unverified claims, zero residue.
"""

from __future__ import annotations

import copy
import json
import os
from typing import Any, Generator
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
import torch.optim as optim

from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    TOTAL_ACTIONS,
    NUM_LIFECYCLE_ACTIONS,
    FEATURE_VECTOR_DIM,
)


class OfflineReplayBuffer:
    """
    Bounded circular buffer storing historical execution transitions for offline reinforcement learning.
    Capable of ingesting real audit ledger logs from the PostgreSQL store (Port 5099).
    """

    def __init__(
        self,
        capacity: int = 50000,
        feature_dim: int = FEATURE_VECTOR_DIM,
        total_actions: int = TOTAL_ACTIONS,
        device: str = "cpu",
    ) -> None:
        self.capacity = capacity
        self.feature_dim = feature_dim
        self.total_actions = total_actions
        self.device = torch.device(device)

        self.features = np.zeros((capacity, feature_dim), dtype=np.float32)
        self.action_masks = np.zeros((capacity, total_actions), dtype=np.int8)
        self.actions = np.zeros(capacity, dtype=np.int64)
        self.rewards = np.zeros(capacity, dtype=np.float32)
        self.next_features = np.zeros((capacity, feature_dim), dtype=np.float32)
        self.next_action_masks = np.zeros((capacity, total_actions), dtype=np.int8)
        self.dones = np.zeros(capacity, dtype=np.float32)

        self.pos: int = 0
        self.size: int = 0

    def add(
        self,
        features: np.ndarray,
        action_mask: np.ndarray,
        action: int,
        reward: float,
        next_features: np.ndarray,
        next_action_mask: np.ndarray,
        done: bool,
    ) -> None:
        """Store a single transition into the offline buffer."""
        idx = self.pos
        self.features[idx] = features
        self.action_masks[idx] = action_mask
        self.actions[idx] = action
        self.rewards[idx] = reward
        self.next_features[idx] = next_features
        self.next_action_masks[idx] = next_action_mask
        self.dones[idx] = 1.0 if done else 0.0

        self.pos = (self.pos + 1) % self.capacity
        self.size = min(self.size + 1, self.capacity)

    def sample(self, batch_size: int) -> dict[str, torch.Tensor]:
        """Randomly sample a mini-batch of transitions as PyTorch tensors."""
        if self.size < batch_size:
            raise ValueError(f"Buffer has {self.size} transitions, cannot sample {batch_size}")

        indices = np.random.randint(0, self.size, size=batch_size)
        return {
            "features": torch.as_tensor(self.features[indices], dtype=torch.float32, device=self.device),
            "action_masks": torch.as_tensor(self.action_masks[indices], dtype=torch.int8, device=self.device),
            "actions": torch.as_tensor(self.actions[indices], dtype=torch.int64, device=self.device),
            "rewards": torch.as_tensor(self.rewards[indices], dtype=torch.float32, device=self.device),
            "next_features": torch.as_tensor(self.next_features[indices], dtype=torch.float32, device=self.device),
            "next_action_masks": torch.as_tensor(self.next_action_masks[indices], dtype=torch.int8, device=self.device),
            "dones": torch.as_tensor(self.dones[indices], dtype=torch.float32, device=self.device),
        }

    def from_audit_ledger(self, ledger_entries: list[dict[str, Any]]) -> int:
        """
        Reconstruct state-action transitions from historical audit ledger records.
        Returns the number of successfully ingested transitions.
        """
        ingested = 0
        plugin_to_idx = {pid: i for i, pid in enumerate(INDEXED_PLUGIN_IDS)}

        for entry in ledger_entries:
            plugin_id = entry.get("plugin_id", "")
            if plugin_id not in plugin_to_idx:
                continue

            plugin_action = NUM_LIFECYCLE_ACTIONS + plugin_to_idx[plugin_id]
            exit_code = entry.get("exit_code", 1)
            duration_ms = float(entry.get("duration_ms", 100.0))

            # Reconstruct initial observation
            obs_s = EnvironmentObservation(
                os_family=entry.get("target_os", "linux"),
                detected_services=entry.get("detected_services", ["http", "ssh"]),
                network_latency_ms=min(duration_ms, 300.0),
                connection_healthy=(exit_code != 142),
            )
            f_s = obs_s.to_feature_vector()
            m_s = np.ones(self.total_actions, dtype=np.int8)

            # Reward calculation based on evidence validity
            reward = 5.0 if exit_code == 0 else -1.0
            done = True

            # Next state observation
            obs_next = copy.deepcopy(obs_s)
            obs_next.current_phase = LifecycleAction.VERIFY_EVIDENCE
            obs_next.checks_completed += 1
            obs_next.evidence_fidelity = 0.95 if exit_code == 0 else 0.20
            f_next = obs_next.to_feature_vector()
            m_next = np.ones(self.total_actions, dtype=np.int8)

            self.add(f_s, m_s, plugin_action, reward, f_next, m_next, done)
            ingested += 1

        return ingested

    def save_npz(self, path: str) -> None:
        """Save replay buffer data to compressed numpy archive."""
        np.savez_compressed(
            path,
            features=self.features[:self.size],
            action_masks=self.action_masks[:self.size],
            actions=self.actions[:self.size],
            rewards=self.rewards[:self.size],
            next_features=self.next_features[:self.size],
            next_action_masks=self.next_action_masks[:self.size],
            dones=self.dones[:self.size],
            size=self.size,
        )

    def load_npz(self, path: str) -> None:
        """Load replay buffer data from compressed numpy archive."""
        data = np.load(path)
        sz = int(data["size"])
        self.size = min(sz, self.capacity)
        self.features[:self.size] = data["features"][:self.size]
        self.action_masks[:self.size] = data["action_masks"][:self.size]
        self.actions[:self.size] = data["actions"][:self.size]
        self.rewards[:self.size] = data["rewards"][:self.size]
        self.next_features[:self.size] = data["next_features"][:self.size]
        self.next_action_masks[:self.size] = data["next_action_masks"][:self.size]
        self.dones[:self.size] = data["dones"][:self.size]
        self.pos = self.size % self.capacity


class MaskedDoubleQNetwork(nn.Module):
    """
    Dual Deep Q-Network with deterministic action masking to prevent overestimation.
    """

    def __init__(
        self,
        feature_dim: int = FEATURE_VECTOR_DIM,
        total_actions: int = TOTAL_ACTIONS,
        hidden_dim: int = 256,
    ) -> None:
        super().__init__()
        self.feature_dim = feature_dim
        self.total_actions = total_actions

        # Q1 Architecture
        self.q1 = nn.Sequential(
            nn.Linear(feature_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, total_actions),
        )

        # Q2 Architecture (Independent path)
        self.q2 = nn.Sequential(
            nn.Linear(feature_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, total_actions),
        )

    def forward(self, features: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        return self.q1(features), self.q2(features)

    def mask_q_values(self, q_values: torch.Tensor, action_mask: torch.Tensor) -> torch.Tensor:
        """Mask out invalid actions by replacing their Q-values with -1e8."""
        masked_q = q_values.clone()
        invalid_mask = action_mask == 0
        masked_q[invalid_mask] = -1e8
        return masked_q


class ConservativeQLearner:
    """
    Offline Reinforcement Learning Agent powered by Conservative Q-Learning (CQL).
    Mitigates distribution shift and overestimation on offline audit ledger data.
    """

    def __init__(
        self,
        feature_dim: int = FEATURE_VECTOR_DIM,
        total_actions: int = TOTAL_ACTIONS,
        hidden_dim: int = 256,
        gamma: float = 0.99,
        tau: float = 0.005,
        cql_alpha: float = 1.0,
        lr: float = 3e-4,
        device: str = "cpu",
    ) -> None:
        self.gamma = gamma
        self.tau = tau
        self.cql_alpha = cql_alpha
        self.device = torch.device(device)
        self.total_actions = total_actions

        # Online and Target Q-networks
        self.q_net = MaskedDoubleQNetwork(feature_dim, total_actions, hidden_dim).to(self.device)
        self.target_q_net = copy.deepcopy(self.q_net).to(self.device)
        self.target_q_net.eval()

        self.optimizer = optim.Adam(self.q_net.parameters(), lr=lr)

    def train_step(self, batch: dict[str, torch.Tensor]) -> dict[str, float]:
        """
        Execute a single Conservative Q-Learning training step on a mini-batch.
        Returns loss diagnostics dictionary.
        """
        features = batch["features"]
        action_masks = batch["action_masks"]
        actions = batch["actions"].unsqueeze(-1)  # (B, 1)
        rewards = batch["rewards"].unsqueeze(-1)  # (B, 1)
        next_features = batch["next_features"]
        next_action_masks = batch["next_action_masks"]
        dones = batch["dones"].unsqueeze(-1)      # (B, 1)

        # 1. Target Q-Value Calculation (Clipped Double Q with action masking)
        with torch.no_grad():
            next_q1, next_q2 = self.target_q_net(next_features)
            masked_next_q1 = self.target_q_net.mask_q_values(next_q1, next_action_masks)
            masked_next_q2 = self.target_q_net.mask_q_values(next_q2, next_action_masks)

            # Greedy next action from Q1
            next_actions = torch.argmax(masked_next_q1, dim=-1, keepdim=True)

            # Evaluate with min(Q1', Q2')
            next_target_q = torch.min(
                masked_next_q1.gather(1, next_actions),
                masked_next_q2.gather(1, next_actions),
            )
            target_q = rewards + (1.0 - dones) * self.gamma * next_target_q

        # 2. Current Q-Estimates for selected actions
        q1_all, q2_all = self.q_net(features)
        q1_val = q1_all.gather(1, actions)
        q2_val = q2_all.gather(1, actions)

        # 3. Standard Bellman TD Loss (MSE)
        td_loss1 = F.mse_loss(q1_val, target_q)
        td_loss2 = F.mse_loss(q2_val, target_q)
        td_loss = 0.5 * (td_loss1 + td_loss2)

        # 4. Conservative Regularization (CQL Penalty)
        # logsumexp(Q(s, a)) pushes down all actions; - E[Q(s, a_data)] pulls up dataset actions
        masked_q1_all = self.q_net.mask_q_values(q1_all, action_masks)
        masked_q2_all = self.q_net.mask_q_values(q2_all, action_masks)

        cql_loss1 = (torch.logsumexp(masked_q1_all, dim=-1, keepdim=True) - q1_val).mean()
        cql_loss2 = (torch.logsumexp(masked_q2_all, dim=-1, keepdim=True) - q2_val).mean()
        cql_loss = 0.5 * (cql_loss1 + cql_loss2)

        # Total Loss
        total_loss = td_loss + self.cql_alpha * cql_loss

        self.optimizer.zero_grad()
        total_loss.backward()
        torch.nn.utils.clip_grad_norm_(self.q_net.parameters(), max_norm=1.0)
        self.optimizer.step()

        # 5. Polyak Soft Target Update: θ' <- τ*θ + (1-τ)*θ'
        with torch.no_grad():
            for param, target_param in zip(self.q_net.parameters(), self.target_q_net.parameters()):
                target_param.data.copy_(self.tau * param.data + (1.0 - self.tau) * target_param.data)

        return {
            "total_loss": float(total_loss.item()),
            "td_loss": float(td_loss.item()),
            "cql_loss": float(cql_loss.item()),
            "q_mean": float(q1_val.mean().item()),
        }

    def select_action(
        self,
        observation: EnvironmentObservation,
        deterministic: bool = True,
    ) -> int:
        """
        Greedy action selection under deterministic Action Masking.
        Guarantees 0.0% invalid action execution.
        """
        feat_vec = observation.to_feature_vector()
        feat_t = torch.as_tensor(feat_vec, dtype=torch.float32, device=self.device).unsqueeze(0)
        mask_t = torch.as_tensor(observation.action_mask, dtype=torch.int8, device=self.device).unsqueeze(0)

        with torch.no_grad():
            q1, q2 = self.q_net(feat_t)
            q = torch.min(q1, q2)
            masked_q = self.q_net.mask_q_values(q, mask_t)

            action = int(torch.argmax(masked_q, dim=-1).item())

        # Fail-closed guarantee
        if observation.action_mask[action] == 0:
            return LifecycleAction.ABSTAIN.value

        return action

    def save_checkpoint(self, path: str) -> None:
        """Save Q-network and optimizer weights."""
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        torch.save({
            "q_net": self.q_net.state_dict(),
            "target_q_net": self.target_q_net.state_dict(),
            "optimizer": self.optimizer.state_dict(),
            "cql_alpha": self.cql_alpha,
            "gamma": self.gamma,
        }, path)

    def load_checkpoint(self, path: str) -> None:
        """Load weights from saved checkpoint."""
        checkpoint = torch.load(path, map_location=self.device, weights_only=True)
        self.q_net.load_state_dict(checkpoint["q_net"])
        self.target_q_net.load_state_dict(checkpoint["target_q_net"])
        self.optimizer.load_state_dict(checkpoint["optimizer"])
        self.cql_alpha = checkpoint.get("cql_alpha", self.cql_alpha)
        self.gamma = checkpoint.get("gamma", self.gamma)
