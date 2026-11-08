#!/usr/bin/env python3
import subprocess
import sys
import scripts.generate_phase17_plugins as g

def run(cmd):
    res = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if res.returncode != 0:
        print(f"FAILED: {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        sys.exit(1)
    return res.stdout.strip()

for b in range(2, 41):
    print(f"\n==================== PROCESSING BATCH {b} / 40 ====================")
    # 1. Generate plugins for batch b
    run(f"python3 scripts/generate_phase17_plugins.py --batch {b}")
    
    # 2. Validate all plugins
    v_out = run("python3 skills/rric00-plugin-developer/scripts/validate_plugin_manifest.py --all plugins")
    print(f"Validation: {v_out.splitlines()[-1]}")
    
    # 3. Build commit message
    specs = [s for s in g.PHASE17_SPECS if s["batch"] == b]
    bullet_points = []
    for s in specs:
        tid = f"{s['technique_id']}.{s['subtechnique_id']}" if s['subtechnique_id'] else s['technique_id']
        bullet_points.append(f"- {tid}: {s['name']}")
    
    tactic_names = sorted(list(set(s['tactic'] for s in specs)))
    tactics_str = ", ".join(tactic_names)
    
    commit_msg = (
        f"feat(plugins): implement phase 17 batch {b} (5 plugins)\n\n"
        f"Tactics: {tactics_str}\n"
        + "\n".join(bullet_points)
        + "\n- Zero residue, 4 safety axioms, Schema v3.0\n\n"
        "Co-authored-by: 0x4nyroot <sefakocyigit10@gmail.com>"
    )
    
    # 4. Stage plugins
    run("git add plugins/")
    
    # 5. Commit
    git_cmd = ["git", "commit", "-m", commit_msg]
    commit_res = subprocess.run(git_cmd, text=True, capture_output=True)
    if commit_res.returncode != 0:
        print(f"Git commit failed on batch {b}:\nSTDOUT:\n{commit_res.stdout}\nSTDERR:\n{commit_res.stderr}")
        sys.exit(1)
    print(f"Committed batch {b}: {commit_res.stdout.splitlines()[0]}")

print("\n[+] All 40 micro-batches generated, validated, and committed successfully!")
