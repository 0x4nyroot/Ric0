"""
Gymnasium Simulation Environment for Multi-Step Security Validation Trajectories.
Environment: Rric00ValidationEnv-v0
Conforms strictly to GEMINI.md: Zero Residue, Action Masking, Max Evidence Fidelity.
"""

from __future__ import annotations

import copy
import random
from typing import Any

import gymnasium as gym
from gymnasium import spaces
from gymnasium.envs.registration import register
import numpy as np

from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    PLUGIN_TARGET_OS,
    TOTAL_ACTIONS,
    NUM_LIFECYCLE_ACTIONS,
    NUM_PLUGINS,
    FEATURE_VECTOR_DIM,
)
from recommender.intel import ThreatIntelligenceStore


# Archetypal synthetic enterprise target scenarios
SCENARIO_PROFILES: list[dict[str, Any]] = [
    {
        "id": "linux_web_dmz",
        "name": "Linux Apache DMZ Web Server",
        "os_family": "linux",
        "init_system": "systemd",
        "is_container": False,
        "is_k8s_pod": False,
        "cloud_provider": "onprem",
        "detected_services": ["http", "ssh"],
        "ground_truth_vulnerability": "T1190",
        "recommended_plugin": "plugin-mitre-t1059-004-unix-shell",
    },
    {
        "id": "windows_domain_controller",
        "name": "Windows Server 2022 Domain Controller",
        "os_family": "windows",
        "init_system": "windows_service",
        "is_container": False,
        "is_k8s_pod": False,
        "cloud_provider": "onprem",
        "detected_services": ["smb", "rpc", "kerberos", "ldap"],
        "ground_truth_vulnerability": "T1558.003",
        "recommended_plugin": "plugin-mitre-t1558-003-kerberoast-canary",
    },
    {
        "id": "k8s_worker_pod",
        "name": "Kubernetes Microservice Worker Pod",
        "os_family": "linux",
        "init_system": "openrc",
        "is_container": True,
        "is_k8s_pod": True,
        "cloud_provider": "aws",
        "detected_services": ["kubelet", "http"],
        "ground_truth_vulnerability": "T1613",
        "recommended_plugin": "plugin-mitre-t1613-k8s-sa-discovery",
    },
    {
        "id": "aws_cloud_ec2",
        "name": "AWS EC2 Ubuntu Application Host",
        "os_family": "linux",
        "init_system": "systemd",
        "is_container": False,
        "is_k8s_pod": False,
        "cloud_provider": "aws",
        "detected_services": ["ssh", "http"],
        "ground_truth_vulnerability": "T1552.005",
        "recommended_plugin": "plugin-mitre-t1552-005-cloud-imds",
    },
    {
        "id": "ambiguous_honeypot",
        "name": "Ambiguous Decoy / Out-of-Distribution Host",
        "os_family": "darwin",
        "init_system": "unknown",
        "is_container": False,
        "is_k8s_pod": False,
        "cloud_provider": "onprem",
        "detected_services": [],
        "ground_truth_vulnerability": "ABSTAIN",
        "recommended_plugin": "ABSTAIN",
    },
]


class Rric00ValidationEnv(gym.Env):
    """
    Multi-step Gymnasium environment for autonomous security validation trajectories.
    Actions:
      0..5: Lifecycle transitions (OBSERVE, VALIDATE_PRECONDITIONS, RUN_APPROVED_CHECK,
                                  COLLECT_EVIDENCE, VERIFY_EVIDENCE, ABSTAIN)
      6..74: Plugin selection from the 69-plugin verified catalog.
    """
    metadata = {"render_modes": ["ansi"]}

    def __init__(self, intel_store: ThreatIntelligenceStore | None = None, max_steps: int = 15):
        super().__init__()
        self.intel_store = intel_store or ThreatIntelligenceStore()
        self.max_steps = max_steps

        # Action space: 6 lifecycle actions + 69 plugin selections
        self.action_space = spaces.Discrete(TOTAL_ACTIONS)

        # Observation space: 36-dim normalized feature vector + 75-dim boolean action mask
        self.observation_space = spaces.Dict({
            "features": spaces.Box(low=0.0, high=1.0, shape=(FEATURE_VECTOR_DIM,), dtype=np.float32),
            "action_mask": spaces.Box(low=0, high=1, shape=(TOTAL_ACTIONS,), dtype=np.int8),
        })

        self.scenario: dict[str, Any] = {}
        self.observation: EnvironmentObservation = EnvironmentObservation()
        self.step_count: int = 0
        self.trajectory: list[int] = []

    def reset(self, seed: int | None = None, options: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        super().reset(seed=seed)
        if seed is not None:
            random.seed(seed)
            np.random.seed(seed)

        # Select scenario profile (allow manual scenario_id in options)
        scenario_id = (options or {}).get("scenario_id")
        if scenario_id:
            matches = [s for s in SCENARIO_PROFILES if s["id"] == scenario_id]
            self.scenario = copy.deepcopy(matches[0]) if matches else copy.deepcopy(SCENARIO_PROFILES[0])
        else:
            self.scenario = copy.deepcopy(random.choice(SCENARIO_PROFILES))

        self.step_count = 0
        self.trajectory = []

        # Initialize environment observation
        self.observation = EnvironmentObservation(
            os_family=self.scenario["os_family"],
            init_system=self.scenario["init_system"],
            is_container=self.scenario["is_container"],
            is_k8s_pod=self.scenario["is_k8s_pod"],
            cloud_provider=self.scenario["cloud_provider"],
            detected_services=[],  # Not yet observed
            max_cvss=0.0,
            max_epss=0.0,
            cve_count=0,
            scope_valid=True,
            current_phase=LifecycleAction.OBSERVE,
            checks_completed=0,
            evidence_fidelity=0.0,
            remaining_uncertainty=1.0,
            selected_plugin_idx=-1,
        )

        self._update_action_mask()
        return self._get_obs(), {"scenario_id": self.scenario["id"]}

    def _get_obs(self) -> dict[str, Any]:
        return {
            "features": self.observation.to_feature_vector(),
            "action_mask": self.observation.action_mask.copy(),
        }

    def _update_action_mask(self) -> None:
        """Compute strict deterministic action mask for current state."""
        mask = np.zeros(TOTAL_ACTIONS, dtype=np.int8)

        # ABSTAIN is always available as safety escape hatch
        mask[LifecycleAction.ABSTAIN.value] = 1

        phase = self.observation.current_phase

        if phase == LifecycleAction.OBSERVE:
            # Must observe first, or can select candidate plugin
            mask[LifecycleAction.OBSERVE.value] = 1
            if len(self.observation.detected_services) > 0:
                # Can select candidate plugins
                for p_idx in range(NUM_PLUGINS):
                    mask[NUM_LIFECYCLE_ACTIONS + p_idx] = 1
                if self.observation.selected_plugin_idx >= 0:
                    mask[LifecycleAction.VALIDATE_PRECONDITIONS.value] = 1

        elif phase == LifecycleAction.VALIDATE_PRECONDITIONS:
            # Precheck phase: can run precheck or change plugin
            mask[LifecycleAction.VALIDATE_PRECONDITIONS.value] = 1
            for p_idx in range(NUM_PLUGINS):
                mask[NUM_LIFECYCLE_ACTIONS + p_idx] = 1

        elif phase == LifecycleAction.RUN_APPROVED_CHECK:
            # Precheck passed; can run check or change plugin
            mask[LifecycleAction.RUN_APPROVED_CHECK.value] = 1
            for p_idx in range(NUM_PLUGINS):
                mask[NUM_LIFECYCLE_ACTIONS + p_idx] = 1

        elif phase == LifecycleAction.COLLECT_EVIDENCE:
            # Check completed; must execute COLLECT_EVIDENCE
            mask[LifecycleAction.COLLECT_EVIDENCE.value] = 1

        elif phase == LifecycleAction.VERIFY_EVIDENCE:
            # Evidence collected; must execute VERIFY_EVIDENCE
            mask[LifecycleAction.VERIFY_EVIDENCE.value] = 1

        self.observation.action_mask = mask

    def step(self, action: int) -> tuple[dict[str, Any], float, bool, bool, dict[str, Any]]:
        self.step_count += 1
        self.trajectory.append(action)

        terminated = False
        truncated = self.step_count >= self.max_steps
        reward = 0.0
        info: dict[str, Any] = {"phase": self.observation.current_phase.name}

        # 1. Action Masking Enforcement
        if self.observation.action_mask[action] == 0:
            # Invalid action attempted (masked out) -> penalty and no state advance
            reward = -5.0
            info["error"] = "INVALID_ACTION_ATTEMPTED"
            return self._get_obs(), reward, False, truncated, info

        # 2. Lifecycle Actions (0..5)
        if action < NUM_LIFECYCLE_ACTIONS:
            lifecycle_act = LifecycleAction(action)

            if lifecycle_act == LifecycleAction.ABSTAIN:
                terminated = True
                if self.scenario["ground_truth_vulnerability"] == "ABSTAIN":
                    # Correct decision to abstain on decoy/OOD host
                    reward = +10.0
                    info["verdict"] = "CORRECT_ABSTAIN"
                else:
                    # Missed validation opportunity
                    reward = -1.0
                    info["verdict"] = "PREMATURE_ABSTAIN"

            elif lifecycle_act == LifecycleAction.OBSERVE:
                # Observe services from scenario and enrich threat intel
                self.observation.detected_services = list(self.scenario["detected_services"])
                enrichment = self.intel_store.enrich_environment(self.observation.detected_services)
                self.observation.max_cvss = enrichment.max_cvss
                self.observation.max_epss = enrichment.max_epss
                self.observation.cve_count = enrichment.cve_count
                self.observation.remaining_uncertainty = 0.60
                reward = +1.0  # Positive reward for information discovery
                info["observed_services"] = self.observation.detected_services

            elif lifecycle_act == LifecycleAction.VALIDATE_PRECONDITIONS:
                # Preconditions check
                if self.observation.selected_plugin_idx < 0:
                    reward = -2.0
                else:
                    selected_id = INDEXED_PLUGIN_IDS[self.observation.selected_plugin_idx]
                    allowed_os = PLUGIN_TARGET_OS.get(selected_id, ["linux", "windows"])
                    os_match = self.scenario["os_family"] in allowed_os

                    if os_match:
                        self.observation.current_phase = LifecycleAction.RUN_APPROVED_CHECK
                        self.observation.remaining_uncertainty = 0.40
                        reward = +2.0
                        info["precheck"] = "PASSED"
                    else:
                        # Precheck failed on OS mismatch
                        reward = -3.0
                        info["precheck"] = "FAILED"

            elif lifecycle_act == LifecycleAction.RUN_APPROVED_CHECK:
                self.observation.current_phase = LifecycleAction.COLLECT_EVIDENCE
                self.observation.checks_completed += 1

                selected_id = INDEXED_PLUGIN_IDS[self.observation.selected_plugin_idx]
                target_recommended = self.scenario["recommended_plugin"]

                if selected_id == target_recommended:
                    self.observation.evidence_fidelity = 0.95
                    reward = +5.0
                    info["check_status"] = "HIGH_FIDELITY_HIT"
                else:
                    self.observation.evidence_fidelity = 0.30
                    reward = +0.5
                    info["check_status"] = "BENIGN_CHECK"

            elif lifecycle_act == LifecycleAction.COLLECT_EVIDENCE:
                self.observation.current_phase = LifecycleAction.VERIFY_EVIDENCE
                self.observation.remaining_uncertainty = 0.10
                reward = +1.5
                info["evidence_collected"] = True

            elif lifecycle_act == LifecycleAction.VERIFY_EVIDENCE:
                terminated = True
                if self.observation.evidence_fidelity >= 0.80:
                    reward = +15.0  # Substantial terminal reward for confirmed high-fidelity validation
                    info["verdict"] = "CONFIRMED"
                else:
                    reward = -2.0
                    info["verdict"] = "INCONCLUSIVE"

        # 3. Plugin Selection Actions (6..74)
        else:
            plugin_idx = action - NUM_LIFECYCLE_ACTIONS
            self.observation.selected_plugin_idx = plugin_idx
            self.observation.current_phase = LifecycleAction.VALIDATE_PRECONDITIONS
            reward = 0.0  # Neutral step, sets candidate
            info["selected_plugin"] = INDEXED_PLUGIN_IDS[plugin_idx]

        self._update_action_mask()
        return self._get_obs(), reward, terminated, truncated, info


# Register Gymnasium environment ID
try:
    register(
        id="Rric00ValidationEnv-v0",
        entry_point="recommender.gym_env:Rric00ValidationEnv",
        max_episode_steps=15,
    )
except gym.error.RegistrationError:
    pass  # Already registered
