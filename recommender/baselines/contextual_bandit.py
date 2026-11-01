"""
Single-Step Contextual Bandit Baseline Agent for Rric00 Validation.
Implements LinUCB (Linear Upper Confidence Bound) with Sherman-Morrison rank-1 updates.
Serves as the empirical myopic baseline demonstrating why multi-step POMDP RL is necessary.
Conforms strictly to GEMINI.md: Deterministic math, zero invalid actions via action masking.
"""

from __future__ import annotations

import os
from typing import Any
import numpy as np

from recommender.spaces import (
    TOTAL_ACTIONS,
    FEATURE_VECTOR_DIM,
    LifecycleAction,
    NUM_LIFECYCLE_ACTIONS,
)


class ContextualBanditAgent:
    """
    LinUCB Contextual Bandit Agent.
    Maintains a ridge regression estimate theta_a for each action a in [0..74],
    using observation feature vectors (dim 36) and action masking.
    """

    def __init__(
        self,
        name: str = "LinUCBContextualBandit",
        alpha: float = 0.2,
        lambda_reg: float = 1.0,
        feature_dim: int = FEATURE_VECTOR_DIM,
        num_actions: int = TOTAL_ACTIONS,
        seed: int = 42,
    ):
        self.name = name
        self.alpha = float(alpha)
        self.lambda_reg = float(lambda_reg)
        self.feature_dim = feature_dim
        self.num_actions = num_actions
        self.rng = np.random.default_rng(seed)

        # Initialize inverse covariance matrices A_a^{-1} = (1 / lambda) * I_d
        self.inv_A: list[np.ndarray] = [
            (np.eye(self.feature_dim, dtype=np.float32) / self.lambda_reg)
            for _ in range(self.num_actions)
        ]
        # Cumulative reward-weighted feature vectors b_a = sum(r * x)
        self.b: list[np.ndarray] = [
            np.zeros(self.feature_dim, dtype=np.float32)
            for _ in range(self.num_actions)
        ]
        # Parameter estimates theta_a = A_a^{-1} * b_a
        self.theta: list[np.ndarray] = [
            np.zeros(self.feature_dim, dtype=np.float32)
            for _ in range(self.num_actions)
        ]

    def _extract_features_and_mask(
        self,
        observation: dict[str, Any] | np.ndarray,
        action_mask: np.ndarray | None = None,
    ) -> tuple[np.ndarray, np.ndarray]:
        if isinstance(observation, dict):
            features = np.asarray(observation.get("features", np.zeros(self.feature_dim, dtype=np.float32)), dtype=np.float32)
            mask = observation.get("action_mask", action_mask)
        else:
            features = np.asarray(observation, dtype=np.float32)
            mask = action_mask

        if mask is None:
            mask = np.ones(self.num_actions, dtype=np.int8)
        else:
            mask = np.asarray(mask, dtype=np.int8)

        return features, mask

    def predict(
        self,
        observation: dict[str, Any] | np.ndarray,
        action_mask: np.ndarray | None = None,
        explore: bool = False,
    ) -> int:
        """
        Predict next action maximizing UCB score among strictly permitted actions in action_mask.
        """
        features, mask = self._extract_features_and_mask(observation, action_mask)

        valid_actions = np.where(mask == 1)[0]
        if len(valid_actions) == 0:
            # Fallback to ABSTAIN if mask is completely empty (should never happen under proper masking)
            return LifecycleAction.ABSTAIN.value

        scores = np.full(self.num_actions, -1e9, dtype=np.float32)

        for a in valid_actions:
            # Expected reward estimate: theta_a^T * x
            mean_est = float(np.dot(self.theta[a], features))

            if explore and self.alpha > 0.0:
                # Variance / uncertainty: sqrt(x^T * A_a^{-1} * x)
                var = float(np.dot(features, np.dot(self.inv_A[a], features)))
                bound = self.alpha * np.sqrt(max(0.0, var))
                scores[a] = mean_est + bound
            else:
                scores[a] = mean_est

        # Argmax with tie-breaking
        best_score = float(np.max(scores[valid_actions]))
        candidates = [a for a in valid_actions if np.isclose(scores[a], best_score, atol=1e-6)]
        if len(candidates) == 1:
            return int(candidates[0])
        return int(self.rng.choice(candidates))

    def update(
        self,
        observation: dict[str, Any] | np.ndarray,
        action: int,
        reward: float,
    ) -> None:
        """
        Update inverse covariance matrix and parameters for action using Sherman-Morrison formula.
        A_{t+1}^{-1} = A_t^{-1} - (A_t^{-1} x x^T A_t^{-1}) / (1 + x^T A_t^{-1} x)
        """
        if action < 0 or action >= self.num_actions:
            return

        features, _ = self._extract_features_and_mask(observation)
        x = features

        # Sherman-Morrison update
        u = np.dot(self.inv_A[action], x)
        denom = 1.0 + float(np.dot(x, u))
        self.inv_A[action] -= np.outer(u, u) / denom

        # Update b and theta
        self.b[action] += float(reward) * x
        self.theta[action] = np.dot(self.inv_A[action], self.b[action])

    def train_online(
        self,
        env,
        num_episodes: int = 100,
        gamma: float = 0.95,
        myopic: bool = False,
    ) -> list[float]:
        """
        Train contextual bandit online on simulated environment episodes.
        If myopic=True, uses immediate single-step rewards r_t.
        If myopic=False, credits trajectory actions with discounted return G_t.
        """
        episode_rewards: list[float] = []

        for ep in range(num_episodes):
            obs, _ = env.reset(seed=int(self.rng.integers(0, 100000)))
            done = False
            trajectory: list[tuple[dict[str, Any], int, float]] = []
            ep_reward = 0.0

            while not done:
                action = self.predict(obs, explore=True)
                next_obs, reward, terminated, truncated, _ = env.step(action)
                trajectory.append((obs, action, reward))
                ep_reward += reward
                obs = next_obs
                done = terminated or truncated

            # Apply updates
            if myopic:
                for step_obs, step_act, step_rew in trajectory:
                    self.update(step_obs, step_act, step_rew)
            else:
                # Monte Carlo discounted return backpropagation
                G = 0.0
                for step_obs, step_act, step_rew in reversed(trajectory):
                    G = step_rew + gamma * G
                    self.update(step_obs, step_act, G)

            episode_rewards.append(ep_reward)

        return episode_rewards

    def evaluate(self, env, num_episodes: int = 50, seed: int = 4000) -> dict[str, float]:
        """
        Evaluate bandit policy with explore=False (pure exploitation).
        Computes the standard benchmark metrics.
        """
        rewards: list[float] = []
        trajectory_lengths: list[int] = []
        confirmations: int = 0
        correct_abstains: int = 0
        decoy_episodes: int = 0
        invalid_actions: int = 0

        for ep in range(num_episodes):
            obs, info = env.reset(seed=seed + ep)
            ep_reward = 0.0
            steps = 0
            is_decoy = info.get("scenario_id") == "ambiguous_honeypot"
            if is_decoy:
                decoy_episodes += 1

            while True:
                action = self.predict(obs, explore=False)
                obs, reward, terminated, truncated, step_info = env.step(action)
                ep_reward += reward
                steps += 1

                if step_info.get("error") == "INVALID_ACTION_ATTEMPTED":
                    invalid_actions += 1

                if terminated:
                    if step_info.get("verdict") == "CONFIRMED":
                        confirmations += 1
                    elif step_info.get("verdict") == "CORRECT_ABSTAIN":
                        correct_abstains += 1
                    break

                if truncated:
                    break

            rewards.append(ep_reward)
            trajectory_lengths.append(steps)

        valid_episodes = num_episodes - decoy_episodes
        valid_accuracy = confirmations / valid_episodes if valid_episodes > 0 else 0.0
        abstain_precision = correct_abstains / decoy_episodes if decoy_episodes > 0 else 1.0
        total_steps = sum(trajectory_lengths)

        return {
            "validation_accuracy": float(valid_accuracy),
            "average_trajectory_length": float(np.mean(trajectory_lengths)),
            "abstention_precision": float(abstain_precision),
            "invalid_action_rate": float(invalid_actions / total_steps) if total_steps > 0 else 0.0,
            "mean_reward": float(np.mean(rewards)),
        }

    def save_weights(self, filepath: str) -> None:
        """Save parameter vectors theta to .npz file."""
        os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
        np.savez_compressed(
            filepath,
            theta=np.array(self.theta, dtype=np.float32),
            alpha=self.alpha,
            lambda_reg=self.lambda_reg,
        )

    def load_weights(self, filepath: str) -> None:
        """Load parameter vectors theta from .npz file."""
        data = np.load(filepath)
        loaded_theta = data["theta"]
        self.theta = [loaded_theta[i] for i in range(self.num_actions)]
