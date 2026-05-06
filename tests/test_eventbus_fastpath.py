"""Smoke test: fast-path classification now happens synchronously in EventBus.publish()."""
import os, sys, time, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pipeline.events import SecurityEvent, EventType, EventBus, RiskLevel


class _FakeLogger:
    def __init__(self): self.flushed = []
    def flush(self, ev): self.flushed.append(ev)


def main():
    logger = _FakeLogger()
    bus = EventBus(timing_logger=logger)

    # Fast-path matching event (file write to authorized_keys)
    ev_fp = SecurityEvent(
        event_type=EventType.FILE_CREATE,
        detail={"path": "C:\\Users\\me\\authorized_keys"},
    )
    ev_fp.verdict_event = threading.Event()
    t0 = time.time()
    bus.publish(ev_fp)
    elapsed_ms = (time.time() - t0) * 1000

    assert ev_fp.risk_level == RiskLevel.CRITICAL, f"expected CRITICAL, got {ev_fp.risk_level}"
    assert ev_fp.verdict_value == 1, f"expected verdict_value=1, got {ev_fp.verdict_value}"
    assert ev_fp.verdict_event.is_set(), "verdict_event was not set"
    assert "verdict_signaled" in ev_fp.timings, "verdict_signaled timestamp not stamped"
    assert "fast_path_hit" in ev_fp.timings, "fast_path_hit timestamp not stamped"
    assert bus.review_queue.qsize() == 0, "fast-path event should not be in review_queue"
    assert bus.stats["fast_path_hits"] == 1, f"stats['fast_path_hits'] = {bus.stats['fast_path_hits']}"
    assert bus.stats["blocked"] == 1, f"stats['blocked'] = {bus.stats['blocked']}"
    assert len(logger.flushed) == 1, f"timing_logger should have flushed 1 event, got {len(logger.flushed)}"
    print(f"OK  fast-path event: synchronous publish() took {elapsed_ms:.2f} ms")

    # Non-fast-path event (benign file write)
    ev_normal = SecurityEvent(
        event_type=EventType.FILE_CREATE,
        detail={"path": "C:\\Users\\me\\app.js"},
    )
    bus.publish(ev_normal)
    assert bus.review_queue.qsize() == 1, "normal event should be in review_queue"
    assert "fast_path_hit" not in ev_normal.timings, "normal event should NOT have fast_path_hit"
    print("OK  normal event: enqueued for Bedrock review")

    print("\nAll fast-path EventBus assertions passed.")


if __name__ == "__main__":
    main()
