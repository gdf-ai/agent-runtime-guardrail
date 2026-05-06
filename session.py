import subprocess
import psutil
import uuid
import time
from dataclasses import dataclass, field


@dataclass
class AgentSession:
    session_id: str = field(default_factory=lambda: f"ses-{uuid.uuid4().hex[:8]}")
    root_pid: int = 0
    command: str = ""
    tracked_pids: set[int] = field(default_factory=set)
    start_time: float = field(default_factory=time.time)
    _proc: subprocess.Popen = field(default=None, repr=False)

    def launch(self, command: str) -> int:
        """Launch agent command as subprocess, return root PID."""
        self.command = command
        self._proc = subprocess.Popen(
            command,
            shell=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        self.root_pid = self._proc.pid
        self.tracked_pids.add(self._proc.pid)
        return self._proc.pid

    def attach(self, pid: int):
        """Attach to existing PID instead of launching."""
        self.root_pid = pid
        self.tracked_pids.add(pid)
        self.command = f"[attached to PID {pid}]"

    def refresh_tree(self) -> set[int]:
        """Walk process tree from root_pid, return newly discovered PIDs."""
        new_pids = set()
        try:
            root = psutil.Process(self.root_pid)
            descendants = root.children(recursive=True)
            for d in descendants:
                new_pids.add(d.pid)
            new_pids.add(self.root_pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        newly_seen = new_pids - self.tracked_pids
        self.tracked_pids = new_pids
        return newly_seen

    def is_session_pid(self, pid: int) -> bool:
        return pid in self.tracked_pids

    def is_alive(self) -> bool:
        try:
            return psutil.Process(self.root_pid).is_running()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False
