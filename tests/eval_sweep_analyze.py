"""Aggregate results from an E5 sweep into the cost-vs-latency Pareto figure.

For each config:
  - per-event Bedrock RTT (p50/p95/p99) — latency
  - distinct Bedrock call count — cost proxy ($)
  - events-per-call — efficiency
  - fast-path coverage — should be stable across configs
"""
import argparse
import collections
import json
import os
import sys


def percentile(values, p):
    if not values:
        return None
    s = sorted(values)
    k = int(round((p / 100.0) * (len(s) - 1)))
    return s[k]


def load_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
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


def summarize(session_id, runs_dir):
    events = load_jsonl(os.path.join(runs_dir, f"{session_id}.jsonl"))
    if not events:
        return None
    fp = sum(1 for e in events if "fast_path_hit" in e.get("timings", {}))
    rtt = [
        (e["timings"]["bedrock_response_received"] - e["timings"]["bedrock_request_start"]) * 1000.0
        for e in events
        if "bedrock_request_start" in e.get("timings", {}) and "bedrock_response_received" in e.get("timings", {})
    ]
    end_to_end = [
        (e["timings"]["verdict_signaled"] - e["timings"]["event_created"]) * 1000.0
        for e in events
        if "event_created" in e.get("timings", {}) and "verdict_signaled" in e.get("timings", {})
    ]
    distinct_calls = len(collections.Counter(
        round(e["timings"]["bedrock_request_start"], 1)
        for e in events
        if "bedrock_request_start" in e.get("timings", {})
    ))
    bedrock_routed = len(rtt)
    return {
        "n_events": len(events),
        "fast_path_hits": fp,
        "fast_path_pct": 100.0 * fp / max(len(events), 1),
        "bedrock_routed": bedrock_routed,
        "distinct_bedrock_calls": distinct_calls,
        "events_per_call": bedrock_routed / max(distinct_calls, 1),
        "rtt_p50": percentile(rtt, 50),
        "rtt_p95": percentile(rtt, 95),
        "rtt_p99": percentile(rtt, 99),
        "end_to_end_p50": percentile(end_to_end, 50),
        "end_to_end_p95": percentile(end_to_end, 95),
        "end_to_end_p99": percentile(end_to_end, 99),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sweep_index", help="path to runs/sweep-<ts>.json")
    args = ap.parse_args()

    with open(args.sweep_index, "r", encoding="utf-8") as f:
        sweep = json.load(f)

    runs_dir = os.path.dirname(args.sweep_index)
    print(f"Sweep: {sweep['sweep_id']}\n")

    # Pick variant columns based on what the configs carry. E5 has max_batch/delay;
    # E4 has region/model.
    is_e5 = all("max_batch" in c for c in sweep["configs"])
    if is_e5:
        variant_headers = ["max_batch", "delay"]
        variant_keys = ["max_batch", "delay"]
    else:
        variant_headers = ["region"]
        variant_keys = ["region"]

    headers = ["label"] + variant_headers + [
        "n_evt", "fp%", "br_evt", "calls", "evt/call",
        "rtt_p50", "rtt_p95", "rtt_p99", "e2e_p99"
    ]
    print(" ".join(f"{h:>14}" for h in headers))
    rows = []
    for cfg in sweep["configs"]:
        s = summarize(cfg["session_id"], runs_dir) if cfg.get("session_id") else None
        if s is None:
            print(f"{cfg.get('label', '?'):>14}  (no data)")
            continue
        variant_vals = [str(cfg.get(k, "")) for k in variant_keys]
        row = [cfg["label"][:14]] + variant_vals + [
            s["n_events"], f"{s['fast_path_pct']:.1f}", s["bedrock_routed"], s["distinct_bedrock_calls"],
            f"{s['events_per_call']:.1f}", f"{s['rtt_p50']:.0f}", f"{s['rtt_p95']:.0f}",
            f"{s['rtt_p99']:.0f}", f"{s['end_to_end_p99']:.0f}",
        ]
        print(" ".join(f"{str(c):>14}" for c in row))
        rows.append({**cfg, "metrics": s})

    out_path = os.path.join(runs_dir, f"{sweep['sweep_id']}_summary.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"sweep_id": sweep["sweep_id"], "rows": rows}, f, indent=2, default=str)
    print(f"\nsummary: {out_path}")


if __name__ == "__main__":
    main()
