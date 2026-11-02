"""
Unit tests for POMDP state observation and action spaces.
"""

import os
import sys

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import numpy as np
import pytest

from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    TOTAL_ACTIONS,
    NUM_LIFECYCLE_ACTIONS,
    NUM_PLUGINS,
    FEATURE_VECTOR_DIM,
)


def test_action_space_dimensions():
    assert NUM_LIFECYCLE_ACTIONS == 6
    assert NUM_PLUGINS == 150
    assert TOTAL_ACTIONS == 156
    assert len(INDEXED_PLUGIN_IDS) == 150


def test_environment_observation_defaults():
    obs = EnvironmentObservation()
    assert obs.os_family == "linux"
    assert obs.current_phase == LifecycleAction.OBSERVE
    assert obs.scope_valid is True
    assert len(obs.action_mask) == TOTAL_ACTIONS
    assert obs.selected_plugin_idx == -1


def test_to_feature_vector_bounds_and_shape():
    obs = EnvironmentObservation(
        os_family="windows",
        is_container=False,
        cloud_provider="aws",
        detected_services=["http", "smb", "rpc"],
        max_cvss=9.8,
        max_epss=0.92,
        cve_count=5,
        current_phase=LifecycleAction.VALIDATE_PRECONDITIONS,
        evidence_fidelity=0.85,
        remaining_uncertainty=0.15,
        selected_plugin_idx=14,
    )
    vec = obs.to_feature_vector()

    assert isinstance(vec, np.ndarray)
    assert vec.dtype == np.float32
    assert vec.shape == (FEATURE_VECTOR_DIM,)
    assert (vec >= 0.0).all()
    assert (vec <= 1.0).all()

    # Check specific one-hot bits
    assert vec[1] == 1.0  # windows
    assert vec[0] == 0.0  # not linux
    assert vec[6] == 1.0  # aws cloud


def test_observation_dict_roundtrip():
    obs1 = EnvironmentObservation(
        os_family="linux",
        detected_services=["ssh", "kubelet"],
        current_phase=LifecycleAction.RUN_APPROVED_CHECK,
        checks_completed=3,
        evidence_fidelity=0.75,
    )
    d = obs1.to_dict()
    obs2 = EnvironmentObservation.from_dict(d)

    assert obs2.os_family == obs1.os_family
    assert obs2.detected_services == obs1.detected_services
    assert obs2.current_phase == obs1.current_phase
    assert obs2.checks_completed == obs1.checks_completed
    assert np.isclose(obs2.evidence_fidelity, obs1.evidence_fidelity)


if __name__ == "__main__":
    pytest.main(["-v", __file__])
