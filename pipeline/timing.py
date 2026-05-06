"""Per-event timing logger.

Writes one JSON line per finalized SecurityEvent to runs/<session_id>.jsonl
for offline latency analysis (A1 paper, E1-E6 experiments). Stage timestamps
are epoch seconds (time.time()); compute deltas in analysis, not here.
"""
import json
import os
import threading
from typing import Optional

from pipeline.events import SecurityEvent


class TimingLogger:
    def __init__(self, session_id: str, runs_dir: Optional[str] = None):
        runs_dir = runs_dir or os.path.join(os.path.dirname(__file__), "..", "runs")
        os.makedirs(runs_dir, exist_ok=True)
        self.path = os.path.join(runs_dir, f"{session_id}.jsonl")
        self._lock = threading.Lock()
        self._fh = open(self.path, "a", encoding="utf-8", buffering=1)

    def flush(self, ev: SecurityEvent):
        record = {
            "id": ev.id,
            "session_id": ev.session_id,
            "type": ev.event_type.value,
            "source_pid": ev.source_pid,
            "source_name": ev.source_name,
            "risk": ev.risk_level.value,
            "verdict_value": ev.verdict_value,
            "bedrock_verdict": ev.bedrock_verdict,
            "timings": ev.timings,
            "detail_keys": list(ev.detail.keys()),
        }
        line = json.dumps(record, default=str)
        with self._lock:
            self._fh.write(line + "\n")

    def close(self):
        with self._lock:
            try:
                self._fh.close()
            except Exception:
                pass
