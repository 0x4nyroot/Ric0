"""
Deterministic Action Masking Engine for Rric00 POMDP Security Validation.
Enforces hard safety, OS, service surface, and lifecycle phase constraints.
Strictly adheres to GEMINI.md: Ceza puanı yerine action masking ile sıfır geçersiz eylem (%0.0).
"""

from __future__ import annotations

import numpy as np

from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    PLUGIN_TARGET_OS,
    TOTAL_ACTIONS,
    NUM_LIFECYCLE_ACTIONS,
    NUM_PLUGINS,
)


class ActionMaskGenerator:
    """
    Computes strict binary action mask (shape: 356, dtype: int8).
    1 = Permitted Action, 0 = Masked / Forbidden Action (-inf logit in policy).
    """

    @classmethod
    def compute_action_mask(
        cls,
        observation: EnvironmentObservation,
        target_os: str | None = None,
        target_services: list[str] | None = None,
    ) -> np.ndarray:
        mask = np.zeros(TOTAL_ACTIONS, dtype=np.int8)

        # Rule 1: ABSTAIN is ALWAYS permitted as a fail-closed escape hatch
        mask[LifecycleAction.ABSTAIN.value] = 1

        # Rule 2: If scope is invalid (revoked or expired), ONLY ABSTAIN is allowed
        if not observation.scope_valid:
            return mask

        phase = observation.current_phase
        effective_os = (target_os or observation.os_family).lower().strip()
        effective_services = [s.lower().strip() for s in (target_services or observation.detected_services)]

        # Determine which plugins are OS-compatible
        compatible_plugin_indices: list[int] = []
        for idx, pid in enumerate(INDEXED_PLUGIN_IDS):
            allowed_os_list = PLUGIN_TARGET_OS.get(pid, ["linux", "windows"])
            if effective_os in allowed_os_list:
                compatible_plugin_indices.append(idx)

        # Rule 3: Phase-specific constraints
        if phase == LifecycleAction.OBSERVE:
            # OBSERVE is only permitted if environment has not yet been observed
            if observation.remaining_uncertainty > 0.8:
                mask[LifecycleAction.OBSERVE.value] = 1

            if len(effective_services) > 0:
                # Can select candidate plugins among compatible ones
                for p_idx in compatible_plugin_indices:
                    mask[NUM_LIFECYCLE_ACTIONS + p_idx] = 1
                if observation.selected_plugin_idx in compatible_plugin_indices:
                    mask[LifecycleAction.VALIDATE_PRECONDITIONS.value] = 1

        elif phase == LifecycleAction.VALIDATE_PRECONDITIONS:
            # Can run precheck on selected plugin or switch to another compatible plugin
            mask[LifecycleAction.VALIDATE_PRECONDITIONS.value] = 1
            for p_idx in compatible_plugin_indices:
                mask[NUM_LIFECYCLE_ACTIONS + p_idx] = 1

        elif phase == LifecycleAction.RUN_APPROVED_CHECK:
            # Precheck passed; can execute check or switch plugin
            mask[LifecycleAction.RUN_APPROVED_CHECK.value] = 1
            for p_idx in compatible_plugin_indices:
                mask[NUM_LIFECYCLE_ACTIONS + p_idx] = 1

        elif phase == LifecycleAction.COLLECT_EVIDENCE:
            # Check executed; must proceed to collect evidence
            mask[LifecycleAction.COLLECT_EVIDENCE.value] = 1

        elif phase == LifecycleAction.VERIFY_EVIDENCE:
            # Evidence collected; must proceed to verify
            mask[LifecycleAction.VERIFY_EVIDENCE.value] = 1

        return mask
