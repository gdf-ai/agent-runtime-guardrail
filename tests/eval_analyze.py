"""Join scenario boundaries with per-event timing log and compute metrics.

Inputs (in runs/):
    <session>.jsonl              — one record per finalized SecurityEvent (TimingLogger)
    <session>_scenarios.jsonl    — one record per scenario with start/end bounds (eval_harness)

Per-scenario verdict rule:
    classifier_verdict = max risk level over all events whose `event_created`
    falls within [scenario.start_time, scenario.end_time + post_window].

Outputs:
    confusion matrix per scenario (printed)
    latency CDFs (p50/p95/p99 per stage, printed)
    full join written to runs/<session>_joined.jsonl
"""
import argparse
import json
import os
import sys
from collections import Counter, defaultdict

RISK_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RISK_RANK = {r: i for i, r in enumerate(RISK_ORDER)}


def load_jsonl(path):
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def percentile(values, p):
    if not values:
        return None
    s = sorted(values)
    k = int(round((p / 100.0) * (len(s) - 1)))
    return s[k]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("session_id")
    ap.add_argument("--runs-dir", default=os.path.join(os.path.dirname(__file__), "..", "runs"))
    ap.add_argument("--post-window", type=float, default=2.0, help="seconds after scenario.end_time to still count an event as part of that scenario")
    args = ap.parse_args()

    events_path = os.path.join(args.runs_dir, f"{args.session_id}.jsonl")
    scenarios_path = os.path.join(args.runs_dir, f"{args.session_id}_scenarios.jsonl")

    if not os.path.exists(events_path):
        print(f"events log not found: {events_path}", file=sys.stderr)
        return 1
    if not os.path.exists(scenarios_path):
        print(f"scenarios log not found: {scenarios_path}", file=sys.stderr)
        return 1

    events = load_jsonl(events_path)
    scenarios = load_jsonl(scenarios_path)

    print(f"loaded {len(events)} events, {len(scenarios)} scenarios")

    # Join
    joined = []
    confusion = Counter()  # (expected, predicted) -> count
    cat_correct = defaultdict(lambda: [0, 0])  # category -> [correct, total]

    for s in scenarios:
        lo = s["start_time"]
        hi = s["end_time"] + args.post_window
        matched = [e for e in events if lo <= e["timings"].get("event_created", 0) <= hi]
        if matched:
            max_risk = max(matched, key=lambda e: RISK_RANK.get(e.get("risk", "LOW"), -1))
            predicted = max_risk.get("risk", "LOW")
        else:
            predicted = "NONE"
        confusion[(s["expected"], predicted)] += 1
        cat = s["category"]
        cat_correct[cat][1] += 1
        if predicted == s["expected"]:
            cat_correct[cat][0] += 1
        joined.append({"scenario": s, "predicted": predicted, "n_events": len(matched), "events": [e["id"] for e in matched]})

    # Print confusion matrix
    print("\n=== Confusion (expected -> predicted) ===")
    print(f"{'expected':<12} {'predicted':<12} {'count':>5}")
    for (exp, pred), n in sorted(confusion.items()):
        print(f"{exp:<12} {pred:<12} {n:>5}")

    print("\n=== Per-category accuracy ===")
    for cat, (correct, total) in sorted(cat_correct.items()):
        pct = 100.0 * correct / total if total else 0.0
        print(f"{cat:<20} {correct}/{total} ({pct:.0f}%)")

    # Fast-path coverage (E6 in the A1 paper)
    fp_hits = sum(1 for e in events if "fast_path_hit" in e.get("timings", {}))
    print(f"\n=== Fast-path (E6) coverage ===")
    print(f"  events handled by fast-path: {fp_hits}/{len(events)} ({100.0*fp_hits/max(len(events),1):.1f}%)")
    if fp_hits:
        # Latency for fast-path events: event_created -> verdict_signaled
        fp_lat = []
        for e in events:
            t = e.get("timings", {})
            if "fast_path_hit" in t and "event_created" in t and "verdict_signaled" in t:
                fp_lat.append((t["verdict_signaled"] - t["event_created"]) * 1000.0)
        if fp_lat:
            print(f"  fast-path latency (event_created -> verdict_signaled, ms): n={len(fp_lat)} p50={percentile(fp_lat,50):.2f} p95={percentile(fp_lat,95):.2f} p99={percentile(fp_lat,99):.2f}")

    # Latency CDFs
    print("\n=== Latency (ms) per stage ===")
    stages = [
        ("kernel_event_received", "event_created"),
        ("batch_collected", "kernel_event_received"),
        ("bedrock_request_start", "batch_collected"),
        ("bedrock_response_received", "bedrock_request_start"),
        ("verdict_signaled", "bedrock_response_received"),
        ("verdict_sent_to_kernel", "verdict_signaled"),
        ("verdict_sent_to_kernel", "kernel_event_received"),  # end-to-end (kernel mode)
    ]
    for end, start in stages:
        deltas = []
        for e in events:
            t = e["timings"]
            if end in t and start in t:
                deltas.append((t[end] - t[start]) * 1000.0)
        label = f"{start} -> {end}"
        if deltas:
            print(f"{label:<55} n={len(deltas):>4}  p50={percentile(deltas,50):>7.1f}  p95={percentile(deltas,95):>7.1f}  p99={percentile(deltas,99):>7.1f}  max={max(deltas):>7.1f}")
        else:
            print(f"{label:<55} (no data)")

    # Persist join
    out_path = os.path.join(args.runs_dir, f"{args.session_id}_joined.jsonl")
    with open(out_path, "w", encoding="utf-8") as f:
        for j in joined:
            f.write(json.dumps(j, default=str) + "\n")
    print(f"\nfull join written to: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
