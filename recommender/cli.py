"""
Command-Line Interface for Rric00 POMDP Policy-Enforced Recommender.
Provides unified training, inference, and ExecutionIntent generation.
Conforms strictly to GEMINI.md: Port 5099, Fail-Closed Scope, Zero Residue.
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
from cryptography.hazmat.primitives.asymmetric import ed25519

# Ensure repository root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from recommender.gym_env import Rric00ValidationEnv, SCENARIO_PROFILES
from recommender.spaces import (
    EnvironmentObservation,
    LifecycleAction,
    INDEXED_PLUGIN_IDS,
    FEATURE_VECTOR_DIM,
    TOTAL_ACTIONS,
)
from recommender.rl.actor_critic import MaskableActorCritic
from recommender.rl.ppo_agent import MaskablePPOAgent
from recommender.rl.trainer import MaskablePPOTrainer, PPOConfig
from recommender.intent import PolicyGate, ExecutionIntent, MANDATORY_DB_PORT


def handle_train(args: argparse.Namespace) -> int:
    """Execute live offline training and save checkpoint."""
    print("=" * 65)
    print("🧠 RRIC00 MASKABLE-PPO VALIDATION AGENT: LIVE TRAINING")
    print("=" * 65)
    print(f"[*] Checkpoint Target: {args.out}")
    print(f"[*] Pre-training Epochs: {args.epochs}")
    print(f"[*] PPO Timesteps: {args.timesteps}")
    print(f"[*] Device: {'cuda' if torch.cuda.is_available() else 'cpu'}")

    env = Rric00ValidationEnv()
    cfg = PPOConfig(
        learning_rate=args.ppo_lr,
        n_steps=128,
        batch_size=32,
        checkpoint_dir=os.path.dirname(args.out) or "data/checkpoints",
    )
    trainer = MaskablePPOTrainer(env=env, config=cfg)

    print("\n[Phase 1/2] Pre-training on multi-step expert POMDP trajectories...")
    t0 = time.time()
    bc_loss = trainer.pretrain_behavioral_cloning(
        num_episodes_per_scenario=args.episodes_per_scenario,
        epochs=args.epochs,
        lr=args.lr,
    )
    t1 = time.time()
    print(f"  ✓ Behavioral cloning completed in {t1 - t0:.2f}s (Final Loss: {bc_loss:.4f})")

    print("\n[Phase 2/2] Executing PPO policy refinement rollouts...")
    num_updates = max(1, args.timesteps // cfg.n_steps)
    for step in range(num_updates):
        stats = trainer.train_step()
        print(
            f"  Update [{step+1}/{num_updates}] "
            f"Policy Loss: {stats['policy_loss']:.4f} | "
            f"Value Loss: {stats['value_loss']:.4f} | "
            f"Mean Ep Reward: {stats['mean_episode_reward']:.2f}"
        )

    saved_path = trainer.save_checkpoint(filepath=args.out)
    print(f"\n[✓] Checkpoint successfully sealed at: {saved_path}")
    print("=" * 65)
    return 0


def handle_inference(args: argparse.Namespace) -> int:
    """Execute live inference to determine validation trajectory and produce signed intent."""
    ckpt_path = args.checkpoint
    if not os.path.exists(ckpt_path):
        print(f"[ERROR] Checkpoint not found at {ckpt_path}. Run 'rico recommend train' first.", file=sys.stderr)
        return 1

    model = MaskableActorCritic()
    ckpt = torch.load(ckpt_path, map_location="cpu")
    model.load_state_dict(ckpt["model_state_dict"])
    agent = MaskablePPOAgent(model=model)

    env = Rric00ValidationEnv()

    # Determine scenario options
    options: dict[str, Any] = {}
    if args.scenario:
        options["scenario_id"] = args.scenario
    obs_dict, info = env.reset(options=options)
    sc = env.scenario

    if not args.json:
        print("=" * 68)
        print("🎯 RRIC00 AUTONOMOUS SECURITY VALIDATION RECOMMENDER")
        print("=" * 68)
        print(f"Target Scenario:   {sc.get('name', sc.get('id', 'Custom Target'))}")
        print(f"Target OS:         {sc.get('os_family', 'unknown').upper()}")
        print(f"Cloud Provider:    {sc.get('cloud_provider', 'onprem').upper()}")
        print(f"Is Container / K8s:{sc.get('is_container', False)} / {sc.get('is_k8s_pod', False)}")
        print("─" * 68)
        print("Trajectory Step-by-Step Decision Trace:")

    trajectory: list[int] = []
    actions_desc: list[str] = []
    total_reward = 0.0
    step_num = 0

    while True:
        step_num += 1
        t0 = time.perf_counter()
        action = agent.predict(obs_dict, deterministic=args.deterministic)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        trajectory.append(action)

        if action < 6:
            act_name = LifecycleAction(action).name
        else:
            p_idx = action - 6
            act_name = f"SELECT_PLUGIN({INDEXED_PLUGIN_IDS[p_idx]})"

        actions_desc.append(act_name)

        next_obs, reward, term, trunc, step_info = env.step(action)
        total_reward += reward

        if not args.json:
            print(f"  [{step_num}] Action: {act_name:<46} (Latency: {latency_ms:.2f}ms, Reward: {reward:+.1f})")

        obs_dict = next_obs
        if term or trunc:
            verdict = step_info.get("verdict", "INCONCLUSIVE")
            break

    fidelity = env.observation.evidence_fidelity
    rec_plugin = (
        INDEXED_PLUGIN_IDS[env.observation.selected_plugin_idx]
        if env.observation.selected_plugin_idx >= 0
        else "NONE"
    )

    result_payload: dict[str, Any] = {
        "scenario_id": sc.get("id"),
        "target_os": sc.get("os_family"),
        "verdict": verdict,
        "steps_taken": step_num,
        "total_reward": total_reward,
        "evidence_fidelity": fidelity,
        "recommended_plugin": rec_plugin,
        "trajectory": trajectory,
        "actions": actions_desc,
    }

    # Policy Gate & Human-in-the-loop signing
    signed_intent_info = None
    if args.approve and rec_plugin != "NONE" and verdict == "CONFIRMED":
        gate = PolicyGate(db_port=MANDATORY_DB_PORT)
        intent = gate.create_intent_from_trajectory(
            target_host=args.target_host or "127.0.0.1",
            target_os=sc.get("os_family", "linux"),
            plugin_id=rec_plugin,
            trajectory=trajectory,
        )

        priv_key = ed25519.Ed25519PrivateKey.generate()
        operator_id = args.operator or "0x4nyroot"
        signed_intent = gate.approve_and_sign_intent(
            intent=intent,
            private_key=priv_key,
            operator_id=operator_id,
        )
        gate.verify_and_dispatch(signed_intent)

        signed_intent_info = {
            "intent_id": signed_intent.intent_id,
            "status": signed_intent.operator_approval,
            "approved_by": signed_intent.approved_by,
            "approval_timestamp": signed_intent.approval_timestamp,
            "signature": signed_intent.signature_hex[:16] + "..." + signed_intent.signature_hex[-16:],
            "db_port_compliance": MANDATORY_DB_PORT,
        }
        result_payload["execution_intent"] = signed_intent.to_dict()

    if args.json:
        print(json.dumps(result_payload, indent=2))
        return 0

    print("─" * 68)
    print(f"Final Decision:    {verdict}")
    print(f"Recommended Probe: {rec_plugin}")
    print(f"Evidence Fidelity: {fidelity:.2f} / 1.00")
    print(f"Total Return:      {total_reward:.2f}")

    if signed_intent_info:
        print("\n🔒 ED25519 SIGNED EXECUTION INTENT (Human-in-the-Loop Approved):")
        print(f"  • Intent ID:     {signed_intent_info['intent_id']}")
        print(f"  • Approved By:   {signed_intent_info['approved_by']}")
        print(f"  • Signature:     {signed_intent_info['signature']}")
        print(f"  • Policy Check:  PostgreSQL Port {signed_intent_info['db_port_compliance']} (Strict Rule)")
        print(f"  • Status:        READY FOR C RUNNER DISPATCH")
    print("=" * 68)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Rric00 Recommender CLI Bridge")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Train subcommand
    train_parser = subparsers.add_parser("train", help="Train MaskablePPO agent")
    train_parser.add_argument("--epochs", type=int, default=160, help="Pre-training epochs (default: 160)")
    train_parser.add_argument("--timesteps", type=int, default=640, help="PPO timesteps (default: 640)")
    train_parser.add_argument("--lr", type=float, default=2e-3, help="BC Learning rate (default: 2e-3)")
    train_parser.add_argument("--ppo-lr", type=float, default=1e-4, help="PPO refinement learning rate (default: 1e-4)")
    train_parser.add_argument("--episodes-per-scenario", type=int, default=40, help="BC episodes per scenario")
    train_parser.add_argument("--out", type=str, default="data/checkpoints/ppo_validation_agent.pt", help="Checkpoint out")

    # Run / Inference subcommand
    run_parser = subparsers.add_parser("run", help="Run inference on target scenario")
    run_parser.add_argument("--scenario", "-s", type=str, default="", help="Scenario ID (e.g. linux_web_dmz)")
    run_parser.add_argument("--target-host", type=str, default="127.0.0.1", help="Target IP / Hostname")
    run_parser.add_argument("--checkpoint", "-c", type=str, default="data/checkpoints/ppo_validation_agent.pt")
    run_parser.add_argument("--deterministic", action="store_true", default=True, help="Deterministic policy")
    run_parser.add_argument("--approve", action="store_true", help="Record human operator approval & Ed25519 signature")
    run_parser.add_argument("--operator", type=str, default="0x4nyroot", help="Approving operator ID")
    run_parser.add_argument("--json", action="store_true", help="Output JSON format")

    args = parser.parse_args()
    if args.command == "train":
        return handle_train(args)
    elif args.command == "run":
        return handle_inference(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
