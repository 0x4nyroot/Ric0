"""
Trajectory Rollout Buffer with Generalized Advantage Estimation (GAE) for Rric00.
Conforms strictly to GEMINI.md: Deterministic math, zero external bloat, exact accounting.
"""

from __future__ import annotations

import numpy as np
import torch
from typing import Generator

from recommender.spaces import FEATURE_VECTOR_DIM, TOTAL_ACTIONS


class RolloutBuffer:
    """
    Fixed-size trajectory rollout buffer storing multi-step transitions.
    Computes Generalized Advantage Estimation (GAE) and yields randomized mini-batches.
    """

    def __init__(
        self,
        buffer_size: int,
        feature_dim: int = FEATURE_VECTOR_DIM,
        total_actions: int = TOTAL_ACTIONS,
        device: str = "cpu",
    ) -> None:
        self.buffer_size = buffer_size
        self.feature_dim = feature_dim
        self.total_actions = total_actions
        self.device = torch.device(device)

        self.features = np.zeros((buffer_size, feature_dim), dtype=np.float32)
        self.action_masks = np.zeros((buffer_size, total_actions), dtype=np.int8)
        self.actions = np.zeros(buffer_size, dtype=np.int64)
        self.rewards = np.zeros(buffer_size, dtype=np.float32)
        self.values = np.zeros(buffer_size, dtype=np.float32)
        self.log_probs = np.zeros(buffer_size, dtype=np.float32)
        self.dones = np.zeros(buffer_size, dtype=np.float32)

        self.advantages = np.zeros(buffer_size, dtype=np.float32)
        self.returns = np.zeros(buffer_size, dtype=np.float32)

        self.pos: int = 0
        self.full: bool = False

    def reset(self) -> None:
        """Clear the buffer for a fresh rollout phase."""
        self.pos = 0
        self.full = False

    def add(
        self,
        feature: np.ndarray,
        action_mask: np.ndarray,
        action: int,
        reward: float,
        value: float,
        log_prob: float,
        done: bool,
    ) -> None:
        """Append a single transition step to the buffer."""
        if self.pos >= self.buffer_size:
            raise IndexError("RolloutBuffer overflow: attempt to add to full buffer.")

        self.features[self.pos] = feature
        self.action_masks[self.pos] = action_mask
        self.actions[self.pos] = action
        self.rewards[self.pos] = reward
        self.values[self.pos] = value
        self.log_probs[self.pos] = log_prob
        self.dones[self.pos] = 1.0 if done else 0.0

        self.pos += 1
        if self.pos == self.buffer_size:
            self.full = True

    def compute_returns_and_advantages(
        self,
        last_value: float,
        last_done: bool,
        gamma: float = 0.99,
        gae_lambda: float = 0.95,
    ) -> None:
        """
        Compute Generalized Advantage Estimation (GAE-Lambda) and discounted returns.
        delta_t = r_t + gamma * V(s_{t+1}) * (1 - d_t) - V(s_t)
        A_t = delta_t + gamma * lambda * (1 - d_t) * A_{t+1}
        R_t = A_t + V(s_t)
        """
        last_gae_lam = 0.0
        n_steps = self.pos

        for step in reversed(range(n_steps)):
            if step == n_steps - 1:
                next_non_terminal = 1.0 - (1.0 if last_done else 0.0)
                next_value = last_value
            else:
                next_non_terminal = 1.0 - self.dones[step]
                next_value = self.values[step + 1]

            delta = self.rewards[step] + gamma * next_value * next_non_terminal - self.values[step]
            last_gae_lam = delta + gamma * gae_lambda * next_non_terminal * last_gae_lam
            self.advantages[step] = last_gae_lam

        self.returns[:n_steps] = self.advantages[:n_steps] + self.values[:n_steps]

    def get_batches(
        self, batch_size: int
    ) -> Generator[
        tuple[
            torch.Tensor,
            torch.Tensor,
            torch.Tensor,
            torch.Tensor,
            torch.Tensor,
            torch.Tensor,
            torch.Tensor,
        ],
        None,
        None,
    ]:
        """
        Generate mini-batches of randomized tensors for PPO epochs.
        Normalizes advantages across the collected rollout slice.
        """
        n_steps = self.pos
        if n_steps == 0:
            return

        # Normalize advantages for variance reduction and gradient stability
        adv_slice = self.advantages[:n_steps]
        adv_mean = np.mean(adv_slice)
        adv_std = np.std(adv_slice) + 1e-8
        norm_advantages = (adv_slice - adv_mean) / adv_std

        indices = np.random.permutation(n_steps)
        for start_idx in range(0, n_steps, batch_size):
            batch_indices = indices[start_idx : start_idx + batch_size]

            yield (
                torch.as_tensor(self.features[batch_indices], dtype=torch.float32, device=self.device),
                torch.as_tensor(self.action_masks[batch_indices], dtype=torch.int8, device=self.device),
                torch.as_tensor(self.actions[batch_indices], dtype=torch.int64, device=self.device),
                torch.as_tensor(self.log_probs[batch_indices], dtype=torch.float32, device=self.device),
                torch.as_tensor(norm_advantages[batch_indices], dtype=torch.float32, device=self.device),
                torch.as_tensor(self.returns[batch_indices], dtype=torch.float32, device=self.device),
                torch.as_tensor(self.values[batch_indices], dtype=torch.float32, device=self.device),
            )
