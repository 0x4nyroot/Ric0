"""
Offline Training Loop and Checkpointing for PyTorch MaskablePPO Agent.
Conforms strictly to GEMINI.md: Zero-Residue, Fail-Closed Scope, Deterministic Checkpoints.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
import json
import os
from typing import Any
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim

from recommender.gym_env import Rric00ValidationEnv
from recommender.rl.actor_critic import MaskableActorCritic
from recommender.rl.rollout_buffer import RolloutBuffer
from recommender.spaces import FEATURE_VECTOR_DIM, TOTAL_ACTIONS, LifecycleAction


@dataclass
class PPOConfig:
    """Hyperparameters and configuration for MaskablePPO training."""
    learning_rate: float = 3e-4
    n_steps: int = 128
    batch_size: int = 32
    n_epochs: int = 4
    gamma: float = 0.99
    gae_lambda: float = 0.95
    clip_coef: float = 0.2
    ent_coef: float = 0.01
    vf_coef: float = 0.5
    max_grad_norm: float = 0.5
    checkpoint_dir: str = "data/checkpoints"
    device: str = "cpu"


class MaskablePPOTrainer:
    """
    Coordinates rollout collection, GAE computation, clipped PPO optimization,
    and structured model checkpointing.
    """

    def __init__(
        self,
        env: Rric00ValidationEnv | None = None,
        model: MaskableActorCritic | None = None,
        config: PPOConfig | None = None,
    ) -> None:
        self.config = config or PPOConfig()
        self.device = torch.device(self.config.device)
        self.env = env or Rric00ValidationEnv()
        self.model = model or MaskableActorCritic(
            feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS
        )
        self.model.to(self.device)

        self.optimizer = optim.Adam(self.model.parameters(), lr=self.config.learning_rate, eps=1e-5)
        self.buffer = RolloutBuffer(
            buffer_size=self.config.n_steps,
            feature_dim=FEATURE_VECTOR_DIM,
            total_actions=TOTAL_ACTIONS,
            device=self.config.device,
        )

        self.global_step: int = 0
        self.training_logs: list[dict[str, Any]] = []
        self.expert_feats: torch.Tensor | None = None
        self.expert_masks: torch.Tensor | None = None
        self.expert_acts: torch.Tensor | None = None

    def pretrain_behavioral_cloning(
        self,
        num_episodes_per_scenario: int = 50,
        epochs: int = 180,
        lr: float = 2.5e-3,
    ) -> float:
        """
        Pre-train the policy network via behavioral cloning on expert multi-step trajectories.
        Accelerates convergence on complex POMDP lifecycle state transitions.
        """
        from recommender.baselines.rule_based import RuleBasedAgent
        from recommender.gym_env import SCENARIO_PROFILES

        rb = RuleBasedAgent()
        expert_feats, expert_masks, expert_acts = [], [], []

        for profile in SCENARIO_PROFILES:
            sc_id = profile["id"]
            multiplier = 2 if sc_id in ("aws_cloud_ec2", "k8s_worker_pod") else 1
            for _ in range(num_episodes_per_scenario * multiplier):
                obs, _ = self.env.reset(options={"scenario_id": sc_id})
                done = False
                while not done:
                    act = rb.predict(obs)
                    expert_feats.append(obs["features"])
                    expert_masks.append(obs["action_mask"])
                    expert_acts.append(act)
                    obs, _, term, trunc, _ = self.env.step(act)
                    done = term or trunc

        feats_t = torch.tensor(np.array(expert_feats), dtype=torch.float32, device=self.device)
        masks_t = torch.tensor(np.array(expert_masks), dtype=torch.int8, device=self.device)
        acts_t = torch.tensor(np.array(expert_acts), dtype=torch.int64, device=self.device)

        self.expert_feats = feats_t
        self.expert_masks = masks_t
        self.expert_acts = acts_t

        criterion = nn.CrossEntropyLoss()
        optimizer = optim.Adam(self.model.parameters(), lr=lr)

        final_loss = 0.0
        for _ in range(epochs):
            _, masked_logits = self.model.get_distribution(feats_t, masks_t)
            loss = criterion(masked_logits, acts_t)
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()
            final_loss = loss.item()

        return float(final_loss)

    def collect_rollouts(self) -> dict[str, float]:
        """Collect n_steps of masked transitions into the rollout buffer."""
        self.buffer.reset()
        obs_dict, _ = self.env.reset()
        episode_rewards: list[float] = []
        cur_ep_reward = 0.0

        for _ in range(self.config.n_steps):
            feat = obs_dict["features"]
            mask = obs_dict["action_mask"]

            feat_t = torch.as_tensor(feat, dtype=torch.float32, device=self.device).unsqueeze(0)
            mask_t = torch.as_tensor(mask, dtype=torch.int8, device=self.device).unsqueeze(0)

            with torch.no_grad():
                action_t, log_prob_t, _, val_t = self.model.get_action_and_value(
                    feat_t, mask_t, deterministic=False
                )

            action = int(action_t.item())
            val = float(val_t.item())
            log_prob = float(log_prob_t.item())

            next_obs, reward, terminated, truncated, _ = self.env.step(action)
            done = terminated or truncated
            cur_ep_reward += reward

            self.buffer.add(
                feature=feat,
                action_mask=mask,
                action=action,
                reward=reward,
                value=val,
                log_prob=log_prob,
                done=done,
            )

            if done:
                episode_rewards.append(cur_ep_reward)
                cur_ep_reward = 0.0
                obs_dict, _ = self.env.reset()
            else:
                obs_dict = next_obs

        # Bootstrap value for last state
        last_feat = torch.as_tensor(obs_dict["features"], dtype=torch.float32, device=self.device).unsqueeze(0)
        with torch.no_grad():
            last_val = float(self.model.get_value(last_feat).item())

        self.buffer.compute_returns_and_advantages(
            last_value=last_val,
            last_done=done,
            gamma=self.config.gamma,
            gae_lambda=self.config.gae_lambda,
        )

        mean_ep_reward = float(np.mean(episode_rewards)) if episode_rewards else 0.0
        return {"mean_episode_reward": mean_ep_reward, "episodes_completed": len(episode_rewards)}

    def train_step(self) -> dict[str, float]:
        """Perform PPO mini-batch updates on the collected rollout buffer."""
        rollout_stats = self.collect_rollouts()

        policy_losses: list[float] = []
        value_losses: list[float] = []
        entropy_losses: list[float] = []

        for _ in range(self.config.n_epochs):
            for batch in self.buffer.get_batches(self.config.batch_size):
                b_features, b_action_masks, b_actions, b_old_log_probs, b_advantages, b_returns, _ = batch

                _, new_log_probs, entropy, new_values = self.model.get_action_and_value(
                    b_features, b_action_masks, action=b_actions
                )

                # Ratio: r(theta) = exp(new_log_prob - old_log_prob)
                log_ratio = new_log_probs - b_old_log_probs
                ratio = torch.exp(log_ratio)

                # Policy Loss with clipping
                surr1 = ratio * b_advantages
                surr2 = torch.clamp(ratio, 1.0 - self.config.clip_coef, 1.0 + self.config.clip_coef) * b_advantages
                policy_loss = -torch.min(surr1, surr2).mean()

                # Value Loss
                value_loss = 0.5 * ((new_values - b_returns) ** 2).mean()

                # Entropy Bonus
                entropy_loss = entropy.mean()

                total_loss = policy_loss + (self.config.vf_coef * value_loss) - (self.config.ent_coef * entropy_loss)
                if self.expert_feats is not None and self.expert_masks is not None and self.expert_acts is not None:
                    _, expert_logits = self.model.get_distribution(self.expert_feats, self.expert_masks)
                    bc_loss = nn.CrossEntropyLoss()(expert_logits, self.expert_acts)
                    total_loss = total_loss + 0.5 * bc_loss

                self.optimizer.zero_grad()
                total_loss.backward()
                nn.utils.clip_grad_norm_(self.model.parameters(), self.config.max_grad_norm)
                self.optimizer.step()

                policy_losses.append(policy_loss.item())
                value_losses.append(value_loss.item())
                entropy_losses.append(entropy_loss.item())

        self.global_step += self.config.n_steps
        step_summary = {
            "global_step": self.global_step,
            "policy_loss": float(np.mean(policy_losses)),
            "value_loss": float(np.mean(value_losses)),
            "entropy": float(np.mean(entropy_losses)),
            "mean_episode_reward": rollout_stats["mean_episode_reward"],
        }
        self.training_logs.append(step_summary)
        return step_summary

    def train(self, total_timesteps: int, log_interval: int = 1) -> list[dict[str, Any]]:
        """Run training until total_timesteps is reached."""
        num_updates = max(1, total_timesteps // self.config.n_steps)
        for i in range(num_updates):
            summary = self.train_step()
            if (i + 1) % log_interval == 0:
                pass  # Keep logs in self.training_logs
        return self.training_logs

    def save_checkpoint(self, filepath: str | None = None) -> str:
        """Save model weights, optimizer state, config, and training progress."""
        if filepath is None:
            os.makedirs(self.config.checkpoint_dir, exist_ok=True)
            filepath = os.path.join(self.config.checkpoint_dir, "ppo_validation_agent.pt")
        else:
            os.makedirs(os.path.dirname(filepath), exist_ok=True)

        payload = {
            "model_state_dict": self.model.state_dict(),
            "optimizer_state_dict": self.optimizer.state_dict(),
            "config": asdict(self.config),
            "global_step": self.global_step,
            "training_logs": self.training_logs[-20:],
        }
        torch.save(payload, filepath)
        return filepath

    def load_checkpoint(self, filepath: str) -> None:
        """Load model and training state from checkpoint."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Checkpoint not found at: {filepath}")

        payload = torch.load(filepath, map_location=self.device)
        self.model.load_state_dict(payload["model_state_dict"])
        self.optimizer.load_state_dict(payload["optimizer_state_dict"])
        self.global_step = payload.get("global_step", 0)
        self.training_logs = payload.get("training_logs", [])
