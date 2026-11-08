"""
Tri-Model Comparative Benchmark Harness for Rric00 Validation Engine.
Evaluates Rule-Based Heuristic, Contextual Bandit, and Multi-Step MaskablePPO.
Conforms strictly to GEMINI.md: Engineering Honesty, Zero Residue, Exact Mathematical Accounting.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any
import numpy as np
import torch

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from recommender.gym_env import Rric00ValidationEnv
from recommender.baselines.rule_based import RuleBasedAgent
from recommender.baselines.contextual_bandit import ContextualBanditAgent
from recommender.rl.actor_critic import MaskableActorCritic
from recommender.rl.ppo_agent import MaskablePPOAgent


class TriModelBenchmarkHarness:
    """
    Executes controlled, reproducible benchmark comparison across the 3 competitor models:
    - Model A: Rule-Based Deterministic Heuristic
    - Model B: Single-Step LinUCB Contextual Bandit
    - Model C: Multi-Step MaskablePPO Agent
    """

    def __init__(
        self,
        env: Rric00ValidationEnv | None = None,
        checkpoint_path: str = "data/checkpoints/ppo_validation_agent.pt",
    ) -> None:
        self.env = env or Rric00ValidationEnv()
        self.checkpoint_path = checkpoint_path

        # 1. Model A: Rule-Based Agent
        self.rule_based = RuleBasedAgent()

        # 2. Model B: Contextual Bandit
        self.bandit = ContextualBanditAgent(alpha=0.5)

        # 3. Model C: MaskablePPO Agent
        model = MaskableActorCritic()
        if os.path.exists(self.checkpoint_path):
            ckpt = torch.load(self.checkpoint_path, map_location="cpu")
            model.load_state_dict(ckpt["model_state_dict"])
        self.ppo = MaskablePPOAgent(model=model)

    def evaluate_model(
        self,
        name: str,
        predict_fn: Any,
        num_episodes: int = 500,
        base_seed: int = 4000,
    ) -> dict[str, Any]:
        """
        Evaluate any agent model producing the 7 canonical Rric00 benchmark metrics.
        """
        rewards: list[float] = []
        trajectory_lengths: list[int] = []
        evidence_scores: list[float] = []
        latencies_ms: list[float] = []

        confirmations: int = 0
        correct_abstains: int = 0
        decoy_episodes: int = 0
        invalid_actions: int = 0
        precheck_failures: int = 0

        for ep in range(num_episodes):
            seed = base_seed + ep
            obs, info = self.env.reset(seed=seed)
            ep_reward = 0.0
            steps = 0
            is_decoy = info.get("scenario_id") == "ambiguous_honeypot"
            if is_decoy:
                decoy_episodes += 1

            while True:
                t0 = time.perf_counter()
                action = predict_fn(obs)
                t1 = time.perf_counter()
                latencies_ms.append((t1 - t0) * 1000.0)

                obs, reward, terminated, truncated, step_info = self.env.step(action)
                ep_reward += reward
                steps += 1

                if step_info.get("error") == "INVALID_ACTION_ATTEMPTED":
                    invalid_actions += 1

                if step_info.get("precheck") == "FAILED":
                    precheck_failures += 1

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
            evidence_scores.append(float(self.env.observation.evidence_fidelity))

        total_steps = sum(trajectory_lengths)
        non_decoy = num_episodes - decoy_episodes
        val_acc = (confirmations / non_decoy) * 100.0 if non_decoy > 0 else 0.0
        abstain_prec = (correct_abstains / decoy_episodes) * 100.0 if decoy_episodes > 0 else 100.0
        inv_rate = (invalid_actions / total_steps) * 100.0 if total_steps > 0 else 0.0
        precheck_fail_rate = (precheck_failures / num_episodes) * 100.0

        return {
            "model_name": name,
            "episodes": num_episodes,
            "validation_accuracy_pct": float(val_acc),
            "evidence_completeness": float(np.mean(evidence_scores)),
            "average_trajectory_length": float(np.mean(trajectory_lengths)),
            "abstention_precision_pct": float(abstain_prec),
            "invalid_action_rate_pct": float(inv_rate),
            "precheck_failure_rate_pct": float(precheck_fail_rate),
            "operational_overhead_ms": float(np.mean(latencies_ms)),
            "mean_reward": float(np.mean(rewards)),
        }

    def run_benchmark(self, num_episodes: int = 500) -> dict[str, Any]:
        """Run evaluation across all 3 models."""
        # 1. Rule-Based Baseline
        rb_res = self.evaluate_model(
            name="Model A: Rule-Based Baseline",
            predict_fn=self.rule_based.predict,
            num_episodes=num_episodes,
        )

        # 2. Contextual Bandit Baseline
        cb_res = self.evaluate_model(
            name="Model B: Contextual Bandit",
            predict_fn=lambda obs: self.bandit.predict(obs, explore=False),
            num_episodes=num_episodes,
        )

        # 3. MaskablePPO Agent
        ppo_res = self.evaluate_model(
            name="Model C: Multi-Step MaskablePPO",
            predict_fn=lambda obs: self.ppo.predict(obs, deterministic=True),
            num_episodes=num_episodes,
        )

        # Empirical Superiority Gate verification
        ppo_superior = (
            ppo_res["validation_accuracy_pct"] >= 95.0
            and ppo_res["invalid_action_rate_pct"] == 0.0
            and ppo_res["average_trajectory_length"] <= rb_res["average_trajectory_length"]
        )

        return {
            "num_episodes": num_episodes,
            "results": {
                "rule_based": rb_res,
                "contextual_bandit": cb_res,
                "maskable_ppo": ppo_res,
            },
            "empirical_superiority_gate_passed": ppo_superior,
        }

    def format_markdown_table(self, benchmark_summary: dict[str, Any]) -> str:
        """Render results in GitHub-flavored Markdown table format."""
        results = benchmark_summary["results"]
        lines = [
            "### 📊 Rric00 Phase 15.1 Karşılaştırmalı Model Değerlendirme Tablosu",
            f"**Toplam Değerlendirilen Senaryo:** {benchmark_summary['num_episodes']} Holdout Topolojisi",
            "",
            "| Metrik | Model A (Rule-Based) | Model B (Contextual Bandit) | Model C (MaskablePPO) | Hedef / Eşik Değeri |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]

        def get_row(label, key, fmt_str, target):
            v_a = fmt_str.format(results["rule_based"][key])
            v_b = fmt_str.format(results["contextual_bandit"][key])
            v_c = fmt_str.format(results["maskable_ppo"][key])
            return f"| **{label}** | {v_a} | {v_b} | {v_c} | {target} |"

        lines.append(get_row("Validation Accuracy (%)", "validation_accuracy_pct", "{:.1f}%", ">= 95.0%"))
        lines.append(get_row("Evidence Completeness", "evidence_completeness", "{:.3f}", "[0.0 - 1.0]"))
        lines.append(get_row("Avg Trajectory Length", "average_trajectory_length", "{:.2f} ad", "Daha Az Adım"))
        lines.append(get_row("Abstention Precision (%)", "abstention_precision_pct", "{:.1f}%", ">= 95.0%"))
        lines.append(get_row("Invalid Action Rate (%)", "invalid_action_rate_pct", "{:.1f}%", "Kesinlikle %0.0"))
        lines.append(get_row("Precheck Failure Rate (%)", "precheck_failure_rate_pct", "{:.1f}%", "< 2.0%"))
        lines.append(get_row("Overhead Latency (ms)", "operational_overhead_ms", "{:.3f} ms", "< 50.0 ms"))
        lines.append(get_row("Ortalama Ödül (Mean Reward)", "mean_reward", "{:.2f}", "Maksimum Ödül"))

        gate_status = "✅ GEÇTİ (Üretime Uygun)" if benchmark_summary["empirical_superiority_gate_passed"] else "❌ KALDI"
        lines.extend([
            "",
            f"**Ampirik Üstünlük Kapısı (Empirical Superiority Gate):** {gate_status}",
        ])
        return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Rric00 Tri-Model Benchmark Harness")
    parser.add_argument("--episodes", type=int, default=500, help="Number of holdout episodes to evaluate (default: 500)")
    parser.add_argument("--json-out", type=str, default="", help="Path to save JSON benchmark summary")
    args = parser.parse_args()

    harness = TriModelBenchmarkHarness()
    summary = harness.run_benchmark(num_episodes=args.episodes)
    table = harness.format_markdown_table(summary)
    print(table)

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(summary, f, indent=2)
        print(f"\nJSON summary written to: {args.json_out}")


if __name__ == "__main__":
    main()
