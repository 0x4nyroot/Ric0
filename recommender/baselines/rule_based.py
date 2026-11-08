"""
Deterministic Rule-Based Heuristic Baseline Agent for Rric00 Validation.
Provides the competitive standard against which RL models must prove superiority.
Conforms strictly to GEMINI.md: No hallucinations, exact math, zero invalid actions.
"""

from __future__ import annotations

from typing import Any
import numpy as np

from recommender.spaces import (
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    NUM_LIFECYCLE_ACTIONS,
    TOTAL_ACTIONS,
)


class RuleBasedAgent:
    """
    Deterministic rule-based agent for multi-step security validation trajectories.
    Uses domain-expert heuristics based on detected services, OS family, and cloud context.
    """

    def __init__(self, name: str = "RuleBasedHeuristic"):
        self.name = name

    def predict(self, observation: dict[str, Any] | np.ndarray, action_mask: np.ndarray | None = None) -> int:
        """
        Choose next action based on current observation features and action mask.
        """
        if isinstance(observation, dict):
            features = observation.get("features", np.zeros(36, dtype=np.float32))
            mask = observation.get("action_mask", action_mask)
        else:
            features = observation
            mask = action_mask

        if mask is None:
            mask = np.ones(TOTAL_ACTIONS, dtype=np.int8)

        # 1. Inspect Feature Vector Dimensions:
        # Indices 0..2: OS (0=linux, 1=windows, 2=darwin)
        is_linux = features[0] > 0.5
        is_windows = features[1] > 0.5
        is_darwin = features[2] > 0.5

        # Indices 3..4: Container / K8s Pod
        is_k8s = features[4] > 0.5

        # Indices 5..7: Cloud (5=onprem, 6=aws, 7=azure)
        is_aws = features[6] > 0.5

        # Indices 8..22: Services
        # 8:http, 9:https, 10:ssh, 11:smb, 12:rpc, 13:rdp, 14:ftp, 15:sftp, 16:kubelet, 17:dns, 18:kerberos
        has_http = features[8] > 0.5 or features[9] > 0.5
        has_smb = features[11] > 0.5
        has_kubelet = features[16] > 0.5
        has_kerberos = features[18] > 0.5

        # Index 26: current_phase / 6.0
        phase_float = features[26] * 6.0
        phase = int(round(phase_float))

        # Index 29: remaining_uncertainty (starts at 1.0, reduces to 0.6 on OBSERVE)
        remaining_uncertainty = features[29]

        # Index 31: is plugin selected?
        plugin_selected = features[31] > 0.5

        # Decision Logic:
        # Phase 0: OBSERVE
        if phase == LifecycleAction.OBSERVE.value:
            # If not yet observed (remaining_uncertainty >= 0.90) and OBSERVE is valid, observe first
            if remaining_uncertainty >= 0.90 and mask[LifecycleAction.OBSERVE.value] == 1:
                return LifecycleAction.OBSERVE.value

            # If already observed or observe not available, determine candidate plugin
            candidate_pid = self._select_candidate_plugin(
                is_windows=is_windows,
                is_linux=is_linux,
                is_k8s=is_k8s,
                is_aws=is_aws,
                has_smb=has_smb,
                has_kerberos=has_kerberos,
                has_kubelet=has_kubelet,
                has_http=has_http,
            )

            if candidate_pid == "ABSTAIN":
                return LifecycleAction.ABSTAIN.value

            if candidate_pid in INDEXED_PLUGIN_IDS:
                p_idx = INDEXED_PLUGIN_IDS.index(candidate_pid)
                p_action = NUM_LIFECYCLE_ACTIONS + p_idx
                if not plugin_selected and mask[p_action] == 1:
                    return p_action

            if mask[LifecycleAction.VALIDATE_PRECONDITIONS.value] == 1 and plugin_selected:
                return LifecycleAction.VALIDATE_PRECONDITIONS.value

            return LifecycleAction.ABSTAIN.value

        # Phase 1: VALIDATE_PRECONDITIONS
        elif phase == LifecycleAction.VALIDATE_PRECONDITIONS.value:
            if mask[LifecycleAction.VALIDATE_PRECONDITIONS.value] == 1:
                return LifecycleAction.VALIDATE_PRECONDITIONS.value
            return LifecycleAction.ABSTAIN.value

        # Phase 2: RUN_APPROVED_CHECK
        elif phase == LifecycleAction.RUN_APPROVED_CHECK.value:
            if mask[LifecycleAction.RUN_APPROVED_CHECK.value] == 1:
                return LifecycleAction.RUN_APPROVED_CHECK.value
            return LifecycleAction.ABSTAIN.value

        # Phase 3: COLLECT_EVIDENCE
        elif phase == LifecycleAction.COLLECT_EVIDENCE.value:
            if mask[LifecycleAction.COLLECT_EVIDENCE.value] == 1:
                return LifecycleAction.COLLECT_EVIDENCE.value
            return LifecycleAction.ABSTAIN.value

        # Phase 4: VERIFY_EVIDENCE
        elif phase == LifecycleAction.VERIFY_EVIDENCE.value:
            if mask[LifecycleAction.VERIFY_EVIDENCE.value] == 1:
                return LifecycleAction.VERIFY_EVIDENCE.value
            return LifecycleAction.ABSTAIN.value

        return LifecycleAction.ABSTAIN.value

    def _select_candidate_plugin(
        self,
        is_windows: bool,
        is_linux: bool,
        is_k8s: bool,
        is_aws: bool,
        has_smb: bool,
        has_kerberos: bool,
        has_kubelet: bool,
        has_http: bool,
    ) -> str:
        if is_windows and (has_kerberos or has_smb):
            return "plugin-mitre-t1558-003-kerberoast-canary"
        if is_k8s and has_kubelet:
            return "plugin-mitre-t1613-k8s-sa-discovery"
        if is_linux and is_aws and has_http:
            return "plugin-mitre-t1552-005-cloud-imds"
        if is_linux and has_http:
            return "plugin-mitre-t1059-004-unix-shell"
        return "ABSTAIN"

    def evaluate(self, env, num_episodes: int = 50) -> dict[str, float]:
        """
        Evaluate agent on given environment over num_episodes.
        Computes 5 core metrics.
        """
        rewards: list[float] = []
        trajectory_lengths: list[int] = []
        confirmations: int = 0
        correct_abstains: int = 0
        decoy_episodes: int = 0
        invalid_actions: int = 0

        for ep in range(num_episodes):
            obs, info = env.reset(seed=1000 + ep)
            ep_reward = 0.0
            steps = 0
            is_decoy = info.get("scenario_id") == "ambiguous_honeypot"
            if is_decoy:
                decoy_episodes += 1

            while True:
                action = self.predict(obs)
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

        valid_accuracy = confirmations / (num_episodes - decoy_episodes) if (num_episodes - decoy_episodes) > 0 else 0.0
        abstain_precision = correct_abstains / decoy_episodes if decoy_episodes > 0 else 1.0

        return {
            "validation_accuracy": float(valid_accuracy),
            "average_trajectory_length": float(np.mean(trajectory_lengths)),
            "abstention_precision": float(abstain_precision),
            "invalid_action_rate": float(invalid_actions / sum(trajectory_lengths)) if sum(trajectory_lengths) > 0 else 0.0,
            "mean_reward": float(np.mean(rewards)),
        }
