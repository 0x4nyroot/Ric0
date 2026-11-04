"""
Sim-to-Real Domain Randomization Engine for Rric00 Validation Environment.
Injects synthetic network noise, latency jitter, packet loss, and firewall RST disruptions
to bridge the gap between deterministic simulation and enterprise production networks.
Conforms strictly to GEMINI.md: Empirical realism, fail-closed safety, mathematical consistency.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import random
from typing import Any
import numpy as np

from recommender.spaces import EnvironmentObservation, LifecycleAction


@dataclass
class DomainRandomizationConfig:
    """Configuration parameters for network and telemetry domain randomization."""
    min_latency_ms: float = 10.0           # Minimum base RTT (ms)
    max_latency_ms: float = 300.0          # Peak jittered RTT (ms) (0-300ms range)
    packet_drop_rate: float = 0.03         # Empirical packet drop probability (2% - 5%)
    firewall_rst_rate: float = 0.015       # Intermediate firewall TCP RST injection probability (1% - 3%)
    delayed_telemetry_rate: float = 0.06   # Delayed evidence arrival probability
    telemetry_noise_std: float = 0.02      # Gaussian perturbation on continuous metrics (CVSS/EPSS)
    enabled: bool = True                   # Master toggle


@dataclass
class NetworkPerturbationResult:
    """Outcome of network domain randomization applied to a single step."""
    latency_ms: float = 0.0
    packet_dropped: bool = False
    rst_injected: bool = False
    telemetry_delayed: bool = False
    effective_fidelity_multiplier: float = 1.0
    degradation_reason: str = "NORMAL"


class DomainRandomizer:
    """
    Stochastic network perturbation engine for bridging the sim-to-real gap.
    Generates realistic enterprise network degradation profiles.
    """

    def __init__(self, config: DomainRandomizationConfig | None = None, seed: int | None = None) -> None:
        self.config = config or DomainRandomizationConfig()
        self.rng = random.Random(seed)
        self.np_rng = np.random.default_rng(seed)

    def sample_network_conditions(self) -> NetworkPerturbationResult:
        """Sample latency jitter, packet drop, and firewall RST states."""
        if not self.config.enabled:
            return NetworkPerturbationResult(latency_ms=10.0, degradation_reason="DISABLED")

        # 1. Latency Jitter (log-normal or bounded uniform)
        latency = self.rng.uniform(self.config.min_latency_ms, self.config.max_latency_ms)

        # 2. Packet Drop Sampling
        packet_dropped = self.rng.random() < self.config.packet_drop_rate

        # 3. Intermediate Firewall TCP RST Injection
        rst_injected = False
        if not packet_dropped:
            rst_injected = self.rng.random() < self.config.firewall_rst_rate

        # 4. Delayed Telemetry
        telemetry_delayed = False
        if not packet_dropped and not rst_injected:
            telemetry_delayed = self.rng.random() < self.config.delayed_telemetry_rate

        # 5. Effective Fidelity Multiplier
        fidelity_mult = 1.0
        reason = "NORMAL"

        if packet_dropped:
            fidelity_mult = 0.0
            reason = "PACKET_DROP"
        elif rst_injected:
            fidelity_mult = 0.15  # Truncated partial evidence
            reason = "FIREWALL_RST"
        elif telemetry_delayed:
            fidelity_mult = 0.70  # Temporarily degraded fidelity
            reason = "DELAYED_TELEMETRY"

        return NetworkPerturbationResult(
            latency_ms=round(latency, 2),
            packet_dropped=packet_dropped,
            rst_injected=rst_injected,
            telemetry_delayed=telemetry_delayed,
            effective_fidelity_multiplier=fidelity_mult,
            degradation_reason=reason,
        )

    def perturb_observation(self, obs: EnvironmentObservation, net_res: NetworkPerturbationResult) -> EnvironmentObservation:
        """
        Inject network telemetry metrics and slight sensor noise into the observation.
        """
        obs.network_latency_ms = net_res.latency_ms
        obs.packet_loss_rate = self.config.packet_drop_rate if self.config.enabled else 0.0
        obs.connection_healthy = not (net_res.packet_dropped or net_res.rst_injected)

        if self.config.enabled and self.config.telemetry_noise_std > 0:
            # Add slight continuous noise to CVSS / EPSS without breaking [0, 1] bounds
            cvss_noise = float(self.np_rng.normal(0, self.config.telemetry_noise_std * 10.0))
            obs.max_cvss = float(np.clip(obs.max_cvss + cvss_noise, 0.0, 10.0))

            epss_noise = float(self.np_rng.normal(0, self.config.telemetry_noise_std))
            obs.max_epss = float(np.clip(obs.max_epss + epss_noise, 0.0, 1.0))

        return obs

    def apply_step_effects(
        self,
        action: int,
        base_reward: float,
        evidence_fidelity: float,
        info: dict[str, Any],
    ) -> tuple[float, float, dict[str, Any]]:
        """
        Applies network perturbation effects to rewards and evidence fidelity.
        Returns: (perturbed_reward, effective_fidelity, updated_info)
        """
        if not self.config.enabled:
            return base_reward, evidence_fidelity, info

        net_res = self.sample_network_conditions()
        info["network_latency_ms"] = net_res.latency_ms
        info["network_event"] = net_res.degradation_reason

        # Latency penalty: High latency slightly discounts operational efficiency
        latency_penalty = (net_res.latency_ms / 300.0) * 0.20
        reward = base_reward - latency_penalty

        fidelity = evidence_fidelity

        # If executing active probe check or evidence collection
        if action in (LifecycleAction.RUN_APPROVED_CHECK.value, LifecycleAction.COLLECT_EVIDENCE.value):
            if net_res.packet_dropped:
                # Execution packet dropped: penalty and zero fidelity for this step
                reward = -2.5
                fidelity = 0.0
                info["network_status"] = "DROPPED"
            elif net_res.rst_injected:
                # Connection reset: partial execution penalty
                reward = -1.5
                fidelity = evidence_fidelity * net_res.effective_fidelity_multiplier
                info["network_status"] = "TCP_RST"
            elif net_res.telemetry_delayed:
                fidelity = evidence_fidelity * net_res.effective_fidelity_multiplier
                info["network_status"] = "DELAYED"
            else:
                info["network_status"] = "HEALTHY"

        return reward, fidelity, info
