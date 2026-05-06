from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional
from queue import Queue
import time
import uuid
import threading


class EventType(Enum):
    FILE_CREATE = "file_create"
    FILE_MODIFY = "file_modify"
    FILE_RENAME = "file_rename"
    FILE_DELETE = "file_delete"
    PROCESS_SPAWN = "process_spawn"
    PROCESS_EXIT = "process_exit"
    NETWORK_CONNECT = "network_connect"


class RiskLevel(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    PENDING = "PENDING"


@dataclass
class SecurityEvent:
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    timestamp: datetime = field(default_factory=datetime.now)
    session_id: str = ""
    event_type: EventType = EventType.FILE_CREATE
    source_pid: Optional[int] = None
    source_name: Optional[str] = None
    detail: dict = field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.PENDING
    bedrock_verdict: Optional[str] = None
    # Kernel mode verdict support: set by KernelMonitor, signaled by BedrockReviewer
    verdict_event: Optional[threading.Event] = field(default=None, repr=False)
    verdict_value: int = 0  # 0=allow, 1=block
    # Per-stage timestamps (epoch seconds) for latency instrumentation.
    # Stage keys: event_created, kernel_event_received, batch_collected,
    # bedrock_request_start, bedrock_response_received, verdict_signaled,
    # verdict_sent_to_kernel. Stages absent from a given path (e.g. user-mode)
    # are simply omitted.
    timings: dict = field(default_factory=lambda: {"event_created": time.time()})


class EventBus:
    """Thread-safe event bus. Monitors publish, dashboard + reviewer consume.

    Fast-path note: classify_fast() runs synchronously in publish() on the
    publishing thread (kernel-monitor or watchdog observer). Events that match
    a pre-registered pattern get a CRITICAL verdict immediately and never
    enter the review_queue. This makes the fast-path latency-of-block
    independent of BedrockReviewer's single-threaded scheduling.
    """

    def __init__(self, timing_logger=None):
        self.all_events: list[SecurityEvent] = []
        self.review_queue: Queue[SecurityEvent] = Queue(maxsize=500)
        self._lock = threading.Lock()
        self._timing_logger = timing_logger
        self.stats = {
            "file": 0,
            "process": 0,
            "network": 0,
            "reviewed": 0,
            "flagged": 0,
            "blocked": 0,
            "bedrock_calls": 0,
            "fast_path_hits": 0,
        }

    def _bump_type_stat(self, event: SecurityEvent):
        if event.event_type.value.startswith("file"):
            self.stats["file"] += 1
        elif event.event_type.value.startswith("process"):
            self.stats["process"] += 1
        elif event.event_type.value.startswith("network"):
            self.stats["network"] += 1

    def publish(self, event: SecurityEvent):
        # Local import avoids a circular dependency with pipeline.fast_path,
        # which imports SecurityEvent / EventType from this module.
        from pipeline.fast_path import classify_fast, stamp_fast_path

        fast = classify_fast(event)
        if fast is not None:
            stamp_fast_path(event, fast[0], fast[1])
            event.timings["verdict_signaled"] = time.time()
            with self._lock:
                self.all_events.append(event)
                self._bump_type_stat(event)
                self.stats["fast_path_hits"] += 1
                self.stats["reviewed"] += 1
                self.stats["flagged"] += 1
            # Kernel-mode signaling: tell the kernel to block.
            if event.verdict_event:
                event.verdict_value = 1  # block
                with self._lock:
                    self.stats["blocked"] += 1
                event.verdict_event.set()
            # Persist to JSONL once.
            if self._timing_logger:
                try:
                    self._timing_logger.flush(event)
                except Exception:
                    pass
            return  # never enter the review_queue

        with self._lock:
            self.all_events.append(event)
            self._bump_type_stat(event)
        # Queue for Bedrock review - every non-fast-path event goes
        try:
            self.review_queue.put_nowait(event)
        except Exception:
            pass  # drop if queue full

    def get_recent(self, n: int = 30) -> list[SecurityEvent]:
        with self._lock:
            return list(self.all_events[-n:])
