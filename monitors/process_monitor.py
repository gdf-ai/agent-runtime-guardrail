import threading
import psutil
from session import AgentSession
from pipeline.events import EventBus, SecurityEvent, EventType
from config import PROCESS_POLL_INTERVAL


class ProcessMonitor:
    def __init__(self, event_bus: EventBus, session: AgentSession):
        self.event_bus = event_bus
        self.session = session
        self._stop = threading.Event()

    def start(self):
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _poll_loop(self):
        while not self._stop.is_set():
            newly_seen = self.session.refresh_tree()
            for pid in newly_seen:
                if pid == self.session.root_pid:
                    continue  # skip the root, we already know about it
                try:
                    p = psutil.Process(pid)
                    parent_name = "unknown"
                    try:
                        parent_name = psutil.Process(p.ppid()).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                    ev = SecurityEvent(
                        session_id=self.session.session_id,
                        event_type=EventType.PROCESS_SPAWN,
                        source_pid=pid,
                        source_name=p.name(),
                        detail={
                            "pid": pid,
                            "name": p.name(),
                            "cmdline": " ".join(p.cmdline()),
                            "parent_pid": p.ppid(),
                            "parent_name": parent_name,
                        },
                    )
                    self.event_bus.publish(ev)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            self._stop.wait(PROCESS_POLL_INTERVAL)

    def stop(self):
        self._stop.set()
