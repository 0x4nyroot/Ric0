"""
High-Level PPO Agent Wrapper with Action Masking and Uncertainty-Gated Abstention.
Conforms strictly to GEMINI.md: 0.0% Invalid Action Rate, Zero Residue, Fail-Closed Scope.
"""

from __future__ import annotations

import copy
from typing import Any
import numpy as np
import torch

from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    TOTAL_ACTIONS,
    FEATURE_VECTOR_DIM,
)
from recommender.rl.actor_critic import MaskableActorCritic
from recommender.rl.uncertainty import UncertaintyEstimator


class MaskablePPOAgent:
    """
    Autonomous Security Validation Agent driven by PyTorch MaskableActorCritic.
    Guarantees 0.0% invalid action execution and fail-closed abstention on out-of-distribution targets.
    """

    def __init__(
        self,
        model: MaskableActorCritic | None = None,
        uncertainty_estimator: UncertaintyEstimator | None = None,
        device: str = "cpu",
        name: str = "MaskablePPO-Agent",
    ) -> None:
        self.device = torch.device(device)
        self.model = model or MaskableActorCritic(
            feature_dim=FEATURE_VECTOR_DIM, total_actions=TOTAL_ACTIONS
        )
        self.model.to(self.device)
        self.uncertainty = uncertainty_estimator or UncertaintyEstimator()
        self.name = name

    def select_action(
        self,
        observation: EnvironmentObservation,
        deterministic: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        """
        Select the next validation action satisfying action mask and uncertainty gates.
        Returns: (action_index, diagnostics_dict)
        """
        # Step 1: Prepare tensors
        feat_vec = observation.to_feature_vector()
        feat_tensor = torch.as_tensor(feat_vec, dtype=torch.float32, device=self.device).unsqueeze(0)
        mask_tensor = torch.as_tensor(observation.action_mask, dtype=torch.int8, device=self.device).unsqueeze(0)

        # Step 2: Evaluate uncertainty and out-of-distribution risk
        uncertainty_score, u_metrics = self.uncertainty.evaluate_uncertainty(
            self.model, feat_tensor, mask_tensor, observation=observation
        )

        # Step 3: Fast escape: If scope is invalid or uncertainty exceeds threshold, ABSTAIN
        if (not observation.scope_valid) or self.uncertainty.should_abstain(uncertainty_score):
            action = LifecycleAction.ABSTAIN.value
            diagnostics = {
                "action": action,
                "action_name": LifecycleAction(action).name,
                "abstain_triggered": True,
                "uncertainty_score": uncertainty_score,
                "metrics": u_metrics,
                "deterministic": deterministic,
            }
            return action, diagnostics

        # Step 4: Normal forward inference with Action Masking
        with torch.no_grad():
            action_t, log_prob_t, entropy_t, val_t = self.model.get_action_and_value(
                feat_tensor, mask_tensor, deterministic=deterministic
            )

        chosen_action = int(action_t.item())

        # Step 5: Strict fail-closed verification: never pick a masked-out action
        if observation.action_mask[chosen_action] == 0:
            # Fallback to ABSTAIN if model somehow produced masked action
            chosen_action = LifecycleAction.ABSTAIN.value

        diagnostics = {
            "action": chosen_action,
            "action_name": LifecycleAction(chosen_action).name if chosen_action < 6 else f"plugin_{chosen_action-6}",
            "abstain_triggered": False,
            "uncertainty_score": uncertainty_score,
            "metrics": u_metrics,
            "value_estimate": float(val_t.item()),
            "deterministic": deterministic,
        }

        return chosen_action, diagnostics

    def evaluate_episode(self, env: Any, deterministic: bool = True) -> dict[str, Any]:
        """
        Execute an autonomous multi-step validation episode on the given Gym environment.
        """
        obs_dict, info = env.reset()
        done = False
        step_count = 0
        total_reward = 0.0
        actions_taken: list[int] = []
        invalid_actions_count = 0

        while not done:
            step_count += 1
            action, diag = self.select_action(env.observation, deterministic=deterministic)
            actions_taken.append(action)

            # Check validity before step
            if env.observation.action_mask[action] == 0:
                invalid_actions_count += 1

            next_obs, reward, terminated, truncated, step_info = env.step(action)
            total_reward += reward
            done = terminated or truncated

        # Terminal state assessment
        scenario_id = env.scenario.get("id", "unknown")
        is_decoy = env.scenario.get("ground_truth_vulnerability") == "ABSTAIN"

        if is_decoy:
            success = (actions_taken[-1] == LifecycleAction.ABSTAIN.value)
        else:
            success = (env.observation.evidence_fidelity >= 0.80 and actions_taken[-1] == LifecycleAction.VERIFY_EVIDENCE.value)

        return {
            "scenario_id": scenario_id,
            "success": success,
            "total_reward": total_reward,
            "steps": step_count,
            "actions": actions_taken,
            "invalid_actions": invalid_actions_count,
            "evidence_fidelity": env.observation.evidence_fidelity,
            "checks_completed": env.observation.checks_completed,
            "final_verdict": step_info.get("verdict", "INCOMPLETE"),
        }
