"""E5 cost-vs-latency Pareto sweep driver.

Launches `run.py eval` once per (BEDROCK_MAX_BATCH, BEDROCK_BATCH_DELAY) combo.
Each config writes its own session JSONL into runs/. The matching session ids
are written to runs/sweep_<timestamp>.json so eval_sweep_analyze.py can join them.

Usage:
    python tests/eval_sweep.py tests/scenarios_pilot.json --repeat 10
"""
import argparse
import json
import os
import subprocess
import sys
import time

# Pre-registered (BEDROCK_MAX_BATCH, BEDROCK_BATCH_DELAY) configurations
# spread along the cost-vs-latency frontier. Frozen 2026-05-04.
SWEEP_CONFIGS = [
    {"max_batch": 1,  "delay": 0.5, "label": "no-batch"},
    {"max_batch": 5,  "delay": 1.0, "label": "small-batch-fast"},
    {"max_batch": 10, "delay": 0.5, "label": "default-batch-fast"},
    {"max_batch": 10, "delay": 2.0, "label": "default"},
    {"max_batch": 20, "delay": 2.0, "label": "large-batch-default-delay"},
    {"max_batch": 20, "delay": 5.0, "label": "large-batch-slow"},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--repeat", type=int, default=10, help="repeats per config (default 10 = ~200 scenarios per config)")
    ap.add_argument("--delay-between", type=float, default=2.0, help="seconds between scenarios (within a config run)")
    args = ap.parse_args()

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    runs_dir = os.path.join(repo_root, "runs")
    os.makedirs(runs_dir, exist_ok=True)
    sweep_id = f"sweep-{int(time.time())}"
    sweep_path = os.path.join(runs_dir, f"{sweep_id}.json")

    sweep_record = {"sweep_id": sweep_id, "manifest": args.manifest, "configs": []}

    for i, cfg in enumerate(SWEEP_CONFIGS):
        print(f"\n=== {i+1}/{len(SWEEP_CONFIGS)} {cfg['label']} (max_batch={cfg['max_batch']}, delay={cfg['delay']}s) ===\n")
        env = os.environ.copy()
        env["AIPROTECT_TIMING_LOG"] = "1"
        env["BEDROCK_MAX_BATCH"] = str(cfg["max_batch"])
        env["BEDROCK_BATCH_DELAY"] = str(cfg["delay"])
        env["BEDROCK_MAX_CALLS"] = "1000"  # generous; the sweep is short per config
        env["AIPROTECT_EVAL_REPEAT"] = str(args.repeat)
        env["AIPROTECT_EVAL_DELAY"] = str(args.delay_between)

        # Note the time before launch so we can correlate the new session_id.
        existing = set(os.listdir(runs_dir))
        cmd = [
            sys.executable,
            os.path.join(repo_root, "run.py"),
            "eval",
            args.manifest,
            "--no-dashboard",
        ]
        log_path = os.path.join(runs_dir, f"{sweep_id}_{cfg['label']}.log")
        with open(log_path, "w", encoding="utf-8") as logf:
            proc = subprocess.run(cmd, env=env, stdout=logf, stderr=subprocess.STDOUT, cwd=repo_root)

        # Find the newly-created session id
        new_files = sorted(set(os.listdir(runs_dir)) - existing)
        session_id = None
        for f in new_files:
            if f.startswith("ses-") and f.endswith(".jsonl") and not f.endswith("_scenarios.jsonl") and not f.endswith("_joined.jsonl"):
                session_id = f.replace(".jsonl", "")
                break
        sweep_record["configs"].append({
            **cfg,
            "session_id": session_id,
            "log": log_path,
            "exit": proc.returncode,
        })
        with open(sweep_path, "w", encoding="utf-8") as f:
            json.dump(sweep_record, f, indent=2)
        print(f"  -> session={session_id}, exit={proc.returncode}, log={log_path}")

    print(f"\nSweep complete. Index: {sweep_path}")


if __name__ == "__main__":
    main()
