"""
Unit tests for Sim-to-Real Domain Randomization and Network Noise Models.
Conforms strictly to GEMINI.md: Empirical realism, 0.0% unverified claims, deterministic seed checks.
"""

from __future__ import annotations

import pytest
import numpy as np

from recommender.domain_randomization import (
    DomainRandomizer,
    DomainRandomizationConfig,
    NetworkPerturbationResult,
)
from recommender.gym_env import Rric00ValidationEnv
from recommender.spaces import EnvironmentObservation, LifecycleAction, FEATURE_VECTOR_DIM


def test_domain_randomizer_sampling_bounds():
    cfg = DomainRandomizationConfig(
        min_latency_ms=10.0,
        max_latency_ms=300.0,
        packet_drop_rate=0.04,
        firewall_rst_rate=0.02,
        enabled=True,
    )
    randomizer = DomainRandomizer(config=cfg, seed=42)

    latencies = []
    dropped_count = 0
    rst_count = 0

    N = 1000
    for _ in range(N):
        res = randomizer.sample_network_conditions()
        assert 10.0 <= res.latency_ms <= 300.0
        latencies.append(res.latency_ms)
        if res.packet_dropped:
            dropped_count += 1
            assert res.effective_fidelity_multiplier == 0.0
        elif res.rst_injected:
            rst_count += 1
            assert res.effective_fidelity_multiplier == 0.15

    # Check that empirical drop and RST rates are within statistical bounds
    drop_rate = dropped_count / N
    rst_rate = rst_count / N
    assert 0.02 <= drop_rate <= 0.07
    assert 0.005 <= rst_rate <= 0.04


def test_observation_perturbation():
    cfg = DomainRandomizationConfig(enabled=True, telemetry_noise_std=0.05)
    randomizer = DomainRandomizer(config=cfg, seed=123)

    obs = EnvironmentObservation(
        max_cvss=8.0,
        max_epss=0.45,
        network_latency_ms=0.0,
        packet_loss_rate=0.0,
        connection_healthy=True,
    )

    net_res = NetworkPerturbationResult(
        latency_ms=155.5,
        packet_dropped=False,
        rst_injected=False,
        telemetry_delayed=False,
    )

    perturbed = randomizer.perturb_observation(obs, net_res)
    assert perturbed.network_latency_ms == 155.5
    assert perturbed.connection_healthy is True

    # Feature vector validation
    feat = perturbed.to_feature_vector()
    assert feat.shape == (FEATURE_VECTOR_DIM,)
    assert 0.0 <= feat[33] <= 1.0  # Latency
    assert feat[35] == 1.0         # Connection healthy


def test_gym_env_with_domain_randomization_enabled():
    cfg = DomainRandomizationConfig(
        min_latency_ms=50.0,
        max_latency_ms=250.0,
        packet_drop_rate=0.05,
        enabled=True,
    )
    randomizer = DomainRandomizer(config=cfg, seed=999)
    env = Rric00ValidationEnv(domain_randomizer=randomizer)

    obs, info = env.reset(seed=999)
    assert "network_latency_ms" in obs["features"] or len(obs["features"]) == 36

    # Execute step 0 (OBSERVE)
    obs, reward, term, trunc, info = env.step(LifecycleAction.OBSERVE.value)
    assert "network_latency_ms" in info
    assert 50.0 <= info["network_latency_ms"] <= 250.0
    assert "network_event" in info
