"""
Rric00 Recommender & Multi-Step POMDP RL Ecosystem Package.
"""

from .spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    TOTAL_ACTIONS,
    NUM_LIFECYCLE_ACTIONS,
    NUM_PLUGINS,
    FEATURE_VECTOR_DIM,
)

__all__ = [
    "EnvironmentObservation",
    "LifecycleAction",
    "INDEXED_PLUGIN_IDS",
    "TOTAL_ACTIONS",
    "NUM_LIFECYCLE_ACTIONS",
    "NUM_PLUGINS",
    "FEATURE_VECTOR_DIM",
]
