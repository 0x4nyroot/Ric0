"""
PyTorch MaskablePPO Actor-Critic Network Architecture for Rric00 Validation Engine.
Conforms strictly to GEMINI.md: Zero-Residue, Fail-Closed Scope, Deterministic Action Masking.
"""

from __future__ import annotations

import torch
import torch.nn as nn
from torch.distributions.categorical import Categorical

from recommender.spaces import FEATURE_VECTOR_DIM, TOTAL_ACTIONS, LifecycleAction


class MaskableActorCritic(nn.Module):
    """
    Policy and Value network supporting deterministic Action Masking.
    Masked actions have logits overridden with -1e8, forcing their selection probability to strictly 0.0%.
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

        # Shared feature representation trunk with LayerNorm and Tanh
        self.shared_trunk = nn.Sequential(
            nn.Linear(feature_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.Tanh(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.Tanh(),
        )

        # Actor head: output logits for all 356 actions
        self.actor_head = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.Tanh(),
            nn.Linear(hidden_dim // 2, total_actions),
        )

        # Critic head: output scalar state value V(s)
        self.critic_head = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.Tanh(),
            nn.Linear(hidden_dim // 2, 1),
        )

        self._init_weights()

    def _init_weights(self) -> None:
        """Orthogonal initialization for stable PPO training."""
        for module in self.modules():
            if isinstance(module, nn.Linear):
                nn.init.orthogonal_(module.weight, gain=1.414)
                if module.bias is not None:
                    nn.init.constant_(module.bias, 0.0)
        # Smaller gain on actor output head
        nn.init.orthogonal_(self.actor_head[-1].weight, gain=0.01)
        # Normal gain on critic head
        nn.init.orthogonal_(self.critic_head[-1].weight, gain=1.0)

    def mask_logits(self, logits: torch.Tensor, action_mask: torch.Tensor) -> torch.Tensor:
        """
        Apply binary action mask.
        Logits for actions where mask == 0 are set to -1e8.
        """
        mask_bool = action_mask.bool()
        # Fallback: ensure at least ABSTAIN is allowed if a corrupted all-zero mask is passed
        all_zeros = (~mask_bool).all(dim=-1, keepdim=True)
        if all_zeros.any():
            mask_bool = mask_bool.clone()
            mask_bool[all_zeros.squeeze(-1), LifecycleAction.ABSTAIN.value] = True

        neg_inf = torch.tensor(-1e8, dtype=logits.dtype, device=logits.device)
        return torch.where(mask_bool, logits, neg_inf)

    def get_distribution(
        self, features: torch.Tensor, action_mask: torch.Tensor
    ) -> tuple[Categorical, torch.Tensor]:
        """
        Compute action distribution and masked logits.
        """
        latent = self.shared_trunk(features)
        raw_logits = self.actor_head(latent)
        masked_logits = self.mask_logits(raw_logits, action_mask)
        dist = Categorical(logits=masked_logits)
        return dist, masked_logits

    def get_action_and_value(
        self,
        features: torch.Tensor,
        action_mask: torch.Tensor,
        action: torch.Tensor | None = None,
        deterministic: bool = False,
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
        """
        Returns: (action, log_prob, entropy, value)
        """
        latent = self.shared_trunk(features)
        raw_logits = self.actor_head(latent)
        masked_logits = self.mask_logits(raw_logits, action_mask)
        dist = Categorical(logits=masked_logits)

        if action is None:
            if deterministic:
                action = torch.argmax(masked_logits, dim=-1)
            else:
                action = dist.sample()

        log_prob = dist.log_prob(action)
        entropy = dist.entropy()
        value = self.critic_head(latent).squeeze(-1)

        return action, log_prob, entropy, value

    def get_value(self, features: torch.Tensor) -> torch.Tensor:
        """Compute state value V(s)."""
        latent = self.shared_trunk(features)
        return self.critic_head(latent).squeeze(-1)

    def forward(
        self, features: torch.Tensor, action_mask: torch.Tensor, deterministic: bool = False
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
        return self.get_action_and_value(features, action_mask, deterministic=deterministic)
