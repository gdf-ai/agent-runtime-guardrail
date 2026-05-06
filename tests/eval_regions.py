"""E4 multi-region latency-floor driver.

Runs the same manifest against multiple Bedrock regions to characterize the
geographic latency floor. Cross-region inference profiles must be enabled in
each target region (already verified for us-east-1, us-west-2, eu-central-1).
"""
import argparse
import json
import os
import subprocess
import sys
import time

# Pre-registered region/model pairs (frozen 2026-05-04). Cross-region inference
# profile prefix (us./eu.) selected per region group.
REGION_CONFIGS = [
    {
        "region": "us-east-1",
        "model": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
        "label": "us-east-1",
    },
    {
        "region": "us-west-2",
        "model": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
        "label": "us-west-2",
    },
    {
        "region": "eu-central-1",
        "model": "eu.anthropic.claude-haiku-4-5-20251001-v1:0",
        "label": "eu-central-1",
    },
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--repeat", type=int, default=10, help="repeats per region (default 10 = ~200 scenarios per region)")
    ap.add_argument("--delay-between", type=float, default=2.0, help="seconds between scenarios within a region run")
    args = ap.parse_args()

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    runs_dir = os.path.join(repo_root, "runs")
    os.makedirs(runs_dir, exist_ok=True)
    sweep_id = f"e4-{int(time.time())}"
    sweep_path = os.path.join(runs_dir, f"{sweep_id}.json")
    sweep_record = {"sweep_id": sweep_id, "manifest": args.manifest, "configs": []}

    for i, cfg in enumerate(REGION_CONFIGS):
        print(f"\n=== {i+1}/{len(REGION_CONFIGS)} {cfg['label']} ===\n")
        env = os.environ.copy()
        env["AIPROTECT_TIMING_LOG"] = "1"
        env["AIPROTECT_AWS_REGION_OVERRIDE"] = cfg["region"]
        env["AIPROTECT_BEDROCK_MODEL_OVERRIDE"] = cfg["model"]
        env["BEDROCK_MAX_CALLS"] = "1000"
        env["AIPROTECT_EVAL_REPEAT"] = str(args.repeat)
        env["AIPROTECT_EVAL_DELAY"] = str(args.delay_between)

        existing = set(os.listdir(runs_dir))
        cmd = [sys.executable, os.path.join(repo_root, "run.py"), "eval", args.manifest, "--no-dashboard"]
        log_path = os.path.join(runs_dir, f"{sweep_id}_{cfg['label']}.log")
        with open(log_path, "w", encoding="utf-8") as logf:
            proc = subprocess.run(cmd, env=env, stdout=logf, stderr=subprocess.STDOUT, cwd=repo_root)

        new_files = sorted(set(os.listdir(runs_dir)) - existing)
        session_id = None
        for f in new_files:
            if f.startswith("ses-") and f.endswith(".jsonl") and not f.endswith("_scenarios.jsonl") and not f.endswith("_joined.jsonl"):
                session_id = f.replace(".jsonl", "")
                break
        sweep_record["configs"].append({**cfg, "session_id": session_id, "log": log_path, "exit": proc.returncode})
        with open(sweep_path, "w", encoding="utf-8") as f:
            json.dump(sweep_record, f, indent=2)
        print(f"  -> session={session_id}, exit={proc.returncode}")

    print(f"\nDone. Index: {sweep_path}")


if __name__ == "__main__":
    main()
