"""
Uncertainty Estimation and Fail-Closed Abstention Mechanism for Rric00 PPO Agent.
Conforms strictly to GEMINI.md: Zero-Residue, Fail-Closed Scope, Mathematical Integrity.
"""

from __future__ import annotations

import math
from typing import Any
import numpy as np
import torch

from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    TOTAL_ACTIONS,
)
from recommender.rl.actor_critic import MaskableActorCritic


class UncertaintyEstimator:
    """
    Estimates policy entropy, distribution flatness, and out-of-distribution (OOD) risk.
    Triggers fail-closed ABSTAIN action when uncertainty exceeds safe operational bounds.
    """

    def __init__(
        self,
        entropy_weight: float = 0.40,
        ood_weight: float = 0.60,
        abstain_threshold: float = 0.65,
    ) -> None:
        self.entropy_weight = entropy_weight
        self.ood_weight = ood_weight
        self.abstain_threshold = abstain_threshold

    def compute_ood_score(self, observation: EnvironmentObservation) -> float:
        """
        Compute heuristic domain mismatch / decoy risk score [0.0 - 1.0].
        High score indicates ambiguous target, missing service surface, or decoy honeypot.
        """
        # If scope is already invalidated, risk is maximum
        if not observation.scope_valid:
            return 1.0

        risk = 0.0

        # Target with 0 detected services is only an OOD decoy IF observation has already occurred
        if observation.remaining_uncertainty <= 0.80:
            if len(observation.detected_services) == 0:
                risk += 0.50
            if observation.cve_count == 0 and observation.max_cvss == 0.0:
                risk += 0.30

        # Unrecognized or exotic OS for server validation (e.g., darwin / macOS decoy)
        if observation.os_family.lower() in ("darwin", "unknown"):
            risk += 0.40

        return float(np.clip(risk, 0.0, 1.0))

    def evaluate_uncertainty(
        self,
        model: MaskableActorCritic,
        features: torch.Tensor,
        action_mask: torch.Tensor,
        observation: EnvironmentObservation | None = None,
    ) -> tuple[float, dict[str, float]]:
        """
        Evaluate composite uncertainty metric U(s) in [0.0 - 1.0].
        Returns: (composite_uncertainty, metrics_dict)
        """
        with torch.no_grad():
            dist, masked_logits = model.get_distribution(features, action_mask)
            entropy = dist.entropy().item()

            # Count valid (unmasked) actions
            valid_actions_count = int(action_mask.sum().item())
            if valid_actions_count <= 1:
                # If only 1 action is valid, entropy is trivial
                normalized_entropy = 0.0
            else:
                max_entropy = math.log(valid_actions_count)
                normalized_entropy = float(np.clip(entropy / max_entropy, 0.0, 1.0))

            ood_score = self.compute_ood_score(observation) if observation is not None else 0.0

            # Composite uncertainty
            composite = (self.entropy_weight * normalized_entropy) + (self.ood_weight * ood_score)
            composite = float(np.clip(composite, 0.0, 1.0))

            metrics = {
                "raw_entropy": entropy,
                "normalized_entropy": normalized_entropy,
                "ood_score": ood_score,
                "composite_uncertainty": composite,
                "valid_actions_count": float(valid_actions_count),
            }

            return composite, metrics

    def should_abstain(self, uncertainty_score: float) -> bool:
        """Determines if the agent must trigger fail-closed ABSTAIN."""
        return uncertainty_score >= self.abstain_threshold
