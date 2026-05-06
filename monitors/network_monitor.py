import threading
import psutil
from session import AgentSession
from pipeline.events import EventBus, SecurityEvent, EventType
from config import NETWORK_POLL_INTERVAL, IGNORE_LOCALHOST


class NetworkMonitor:
    def __init__(self, event_bus: EventBus, session: AgentSession):
        self.event_bus = event_bus
        self.session = session
        self._stop = threading.Event()
        self._seen: set[tuple] = set()

    def start(self):
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _poll_loop(self):
        while not self._stop.is_set():
            # Per-PID approach: works without admin elevation for same-user processes
            for pid in list(self.session.tracked_pids):
                try:
                    p = psutil.Process(pid)
                    conns = p.net_connections(kind="inet")
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

                for c in conns:
                    if not c.raddr:
                        continue
                    remote_ip = c.raddr.ip
                    remote_port = c.raddr.port
                    if remote_ip in IGNORE_LOCALHOST:
                        continue

                    key = (pid, remote_ip, remote_port)
                    if key in self._seen:
                        continue
                    self._seen.add(key)

                    try:
                        pname = p.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pname = "unknown"

                    ev = SecurityEvent(
                        session_id=self.session.session_id,
                        event_type=EventType.NETWORK_CONNECT,
                        source_pid=pid,
                        source_name=pname,
                        detail={
                            "pid": pid,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "status": c.status,
                            "process_name": pname,
                        },
                    )
                    self.event_bus.publish(ev)

            self._stop.wait(NETWORK_POLL_INTERVAL)

    def stop(self):
        self._stop.set()
