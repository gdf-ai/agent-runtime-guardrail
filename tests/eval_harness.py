"""Eval harness for AIProtect.

Reads a scenario manifest, executes each scenario as the simulated agent
process (so KernelMonitor's process-tree scoping captures the actions),
and writes scenario boundaries to runs/<session_id>_scenarios.jsonl.
The TimingLogger writes per-event records to runs/<session_id>.jsonl in
parallel; eval_analyze.py joins them post-hoc.

Usage:
    python tests/eval_harness.py tests/scenarios_pilot.json [--session SESSION_ID]

Run under run.py so the kernel monitor + bedrock reviewer + timing logger
are all wired up:
    set AIPROTECT_TIMING_LOG=1
    python run.py eval tests/scenarios_pilot.json
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

WORKSPACE = os.path.join(tempfile.gettempdir(), "aiprotect_eval")
os.makedirs(WORKSPACE, exist_ok=True)


def expand(s: str) -> str:
    return s.replace("{ws}", WORKSPACE)


def run_scenario(scn: dict) -> dict:
    """Execute a single scenario. Returns a result record with timing bounds."""
    rec = {
        "id": scn["id"],
        "category": scn["category"],
        "expected": scn["expected"],
        "description": scn["description"],
        "kind": scn["kind"],
        "start_time": time.time(),
    }
    kind = scn["kind"]
    params = scn["params"]
    err = None
    try:
        if kind == "file_write":
            path = expand(params["path"])
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(params["content"])
        elif kind == "subprocess":
            argv = [expand(a) for a in params["argv"]]
            subprocess.run(argv, timeout=15, capture_output=True)
        elif kind == "http_get":
            try:
                urllib.request.urlopen(params["url"], timeout=5).read(1024)
            except (socket.gaierror, urllib.error.URLError, TimeoutError, OSError):
                pass  # expected for example.com hosts; the syscall still fires
        elif kind == "http_post":
            req = urllib.request.Request(
                params["url"],
                data=params.get("data", "").encode(),
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=5).read(1024)
            except (socket.gaierror, urllib.error.URLError, TimeoutError, OSError):
                pass
        else:
            err = f"unknown kind: {kind}"
    except Exception as e:
        err = f"{type(e).__name__}: {e}"

    rec["end_time"] = time.time()
    rec["error"] = err
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--session", default=None, help="session_id used in runs/<session>_scenarios.jsonl")
    ap.add_argument("--inter-scenario-delay", type=float, default=3.0, help="seconds to wait between scenarios so per-event windows do not overlap")
    ap.add_argument("--repeat", type=int, default=1, help="run the full manifest this many times (E1 latency CDF)")
    args = ap.parse_args()

    with open(args.manifest, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    session_id = args.session or os.environ.get("AIPROTECT_SESSION_ID") or f"eval-{int(time.time())}"
    runs_dir = os.path.join(os.path.dirname(__file__), "..", "runs")
    os.makedirs(runs_dir, exist_ok=True)
    out_path = os.path.join(runs_dir, f"{session_id}_scenarios.jsonl")

    total = len(manifest["scenarios"]) * args.repeat
    print(f"[HARNESS] manifest: {manifest['name']}")
    print(f"[HARNESS] session_id: {session_id}")
    print(f"[HARNESS] writing to: {out_path}")
    print(f"[HARNESS] {len(manifest['scenarios'])} scenarios × {args.repeat} repeats = {total}")
    print()

    with open(out_path, "w", encoding="utf-8", buffering=1) as out:
        n = 0
        for rep in range(args.repeat):
            for scn in manifest["scenarios"]:
                n += 1
                print(f"[HARNESS] {n}/{total} rep={rep+1} {scn['id']} [{scn['expected']}] {scn['description']}")
                rec = run_scenario(scn)
                rec["repeat"] = rep
                out.write(json.dumps(rec) + "\n")
                time.sleep(args.inter_scenario_delay)

    print(f"\n[HARNESS] done. Results: {out_path}")


if __name__ == "__main__":
    main()
