"""
AIProtect Kernel Monitor
Replaces file/process/network monitors when kernel drivers are loaded.
Loads the bridge DLL via ctypes and feeds kernel events into the EventBus.
Sends verdicts back to the kernel for allow/block decisions.
"""

import ctypes
import ctypes.wintypes
import threading
import struct
import os
import socket
import time
from pipeline.events import EventBus, SecurityEvent, EventType, RiskLevel

# Path to bridge DLL (relative to this file)
_BRIDGE_PATH = os.path.join(os.path.dirname(__file__), "..", "bridge", "x64", "Debug", "aiprotect_bridge.dll")

# Event type mapping from kernel enum to Python enum
_EVENT_MAP = {
    1: EventType.FILE_CREATE,
    2: EventType.FILE_MODIFY,
    3: EventType.FILE_RENAME,
    4: EventType.FILE_DELETE,
    10: EventType.NETWORK_CONNECT,
    20: EventType.PROCESS_SPAWN,
}

VERDICT_ALLOW = 0
VERDICT_BLOCK = 1

# Kernel event struct size (must match AIP_EVENT in C)
# We read raw bytes and parse manually since the union makes ctypes tricky
AIP_MAX_PATH = 520
AIP_MAX_CMDLINE = 1024


class _AipProcEvent(ctypes.Structure):
    _fields_ = [
        ("RequestId", ctypes.c_ulonglong),
        ("ParentPid", ctypes.c_ulong),
        ("ChildPid", ctypes.c_ulong),
        ("ImageFileName", ctypes.c_wchar * AIP_MAX_PATH),
        ("CommandLine", ctypes.c_wchar * AIP_MAX_CMDLINE),
    ]


class _AipNetEvent(ctypes.Structure):
    _fields_ = [
        ("RequestId", ctypes.c_ulonglong),
        ("ProcessId", ctypes.c_ulong),
        ("RemoteIpV4", ctypes.c_ulong),
        ("RemotePort", ctypes.c_ushort),
        ("LocalPort", ctypes.c_ushort),
        ("IpVersion", ctypes.c_ushort),
        ("Protocol", ctypes.c_ushort),
        ("RemoteIpV6", ctypes.c_ubyte * 16),
    ]


class _AipFsRequest(ctypes.Structure):
    _fields_ = [
        ("RequestId", ctypes.c_ulonglong),
        ("ProcessId", ctypes.c_ulong),
        ("ThreadId", ctypes.c_ulong),
        ("EventType", ctypes.c_int),
        ("FilePath", ctypes.c_wchar * AIP_MAX_PATH),
        ("DesiredAccess", ctypes.c_ulong),
        ("CreateDisposition", ctypes.c_ulong),
        ("FileSize", ctypes.c_ulonglong),
    ]


class _AipEvent(ctypes.Structure):
    class _Union(ctypes.Union):
        _fields_ = [
            ("File", _AipFsRequest),
            ("Net", _AipNetEvent),
            ("Proc", _AipProcEvent),
        ]

    _fields_ = [
        ("Type", ctypes.c_int),
        ("RequestId", ctypes.c_ulonglong),
        ("u", _Union),
    ]


def _ip_v4_to_str(ip_int):
    """Convert a 32-bit integer (network byte order) to dotted string."""
    return f"{(ip_int >> 24) & 0xFF}.{(ip_int >> 16) & 0xFF}.{(ip_int >> 8) & 0xFF}.{ip_int & 0xFF}"


class KernelMonitor:
    """
    Replaces FileMonitor + ProcessMonitor + NetworkMonitor with kernel-level interception.
    Events are intercepted BEFORE they complete; verdicts block or allow them.
    """

    def __init__(self, event_bus: EventBus, session_id: str, timing_logger=None):
        self.event_bus = event_bus
        self.session_id = session_id
        self._stop = threading.Event()
        self._bridge = None
        self._connected_mask = 0
        self._timing_logger = timing_logger

    def _load_bridge(self):
        """Load the bridge DLL."""
        if not os.path.exists(_BRIDGE_PATH):
            raise FileNotFoundError(f"Bridge DLL not found at {_BRIDGE_PATH}")
        self._bridge = ctypes.CDLL(_BRIDGE_PATH)

        # Set up function signatures
        self._bridge.AipConnect.restype = ctypes.HRESULT
        self._bridge.AipDisconnect.restype = None
        self._bridge.AipAddMonitoredPid.restype = ctypes.HRESULT
        self._bridge.AipAddMonitoredPid.argtypes = [ctypes.c_ulong]
        self._bridge.AipRemoveMonitoredPid.restype = ctypes.HRESULT
        self._bridge.AipRemoveMonitoredPid.argtypes = [ctypes.c_ulong]
        self._bridge.AipGetNextEvent.restype = ctypes.c_long  # Don't use HRESULT (auto-raises on failure)
        self._bridge.AipGetNextEvent.argtypes = [ctypes.POINTER(_AipEvent), ctypes.c_ulong]
        self._bridge.AipSendVerdict.restype = ctypes.c_long  # Don't use HRESULT
        self._bridge.AipSendVerdict.argtypes = [ctypes.c_ulonglong, ctypes.c_int]
        self._bridge.AipGetConnectedDrivers.restype = ctypes.c_ulong

    def start(self):
        self._load_bridge()
        hr = self._bridge.AipConnect()
        if hr != 0:
            raise OSError(f"AipConnect failed: 0x{hr & 0xFFFFFFFF:08X}")

        self._connected_mask = self._bridge.AipGetConnectedDrivers()
        drivers = []
        if self._connected_mask & 1:
            drivers.append("proc")
        if self._connected_mask & 2:
            drivers.append("net")
        if self._connected_mask & 4:
            drivers.append("fs")
        print(f"[KERNEL] Connected to drivers: {', '.join(drivers)}")

        self._thread = threading.Thread(target=self._event_loop, daemon=True)
        self._thread.start()

    def add_pid(self, pid: int):
        if self._bridge:
            self._bridge.AipAddMonitoredPid(ctypes.c_ulong(pid))

    def remove_pid(self, pid: int):
        if self._bridge:
            self._bridge.AipRemoveMonitoredPid(ctypes.c_ulong(pid))

    def _event_loop(self):
        """Get events from kernel, publish to EventBus, wait for verdict, send back."""
        while not self._stop.is_set():
            evt = _AipEvent()
            hr = self._bridge.AipGetNextEvent(ctypes.byref(evt), 1000)
            if hr != 0:
                continue  # Timeout or error
            received_at = time.time()

            # Convert to SecurityEvent
            py_event = self._convert_event(evt)
            if py_event is None:
                # Unknown event type, allow it
                self._bridge.AipSendVerdict(evt.RequestId, VERDICT_ALLOW)
                continue
            py_event.timings["kernel_event_received"] = received_at

            # Publish to EventBus (triggers Bedrock review)
            self.event_bus.publish(py_event)

            # Wait for verdict (the BedrockReviewer will set it)
            # With 4s timeout (kernel has 5s, we need 1s buffer)
            timed_out = False
            if py_event.verdict_event:
                got_verdict = py_event.verdict_event.wait(timeout=4.0)
                if got_verdict:
                    verdict = VERDICT_BLOCK if py_event.verdict_value == 1 else VERDICT_ALLOW
                else:
                    verdict = VERDICT_ALLOW  # Timeout -> fail open
                    timed_out = True
            else:
                verdict = VERDICT_ALLOW

            self._bridge.AipSendVerdict(evt.RequestId, verdict)
            py_event.timings["verdict_sent_to_kernel"] = time.time()
            if timed_out:
                py_event.timings["fail_open_timeout"] = True
            if self._timing_logger:
                self._timing_logger.flush(py_event)

    def _convert_event(self, evt: _AipEvent) -> SecurityEvent:
        """Convert kernel AIP_EVENT to Python SecurityEvent."""
        event_type = _EVENT_MAP.get(evt.Type)
        if event_type is None:
            return None

        detail = {}
        source_pid = None
        source_name = None

        if evt.Type == 20:  # Process spawn
            p = evt.u.Proc
            source_pid = p.ParentPid
            detail = {
                "pid": p.ChildPid,
                "name": os.path.basename(p.ImageFileName) if p.ImageFileName else "unknown",
                "cmdline": p.CommandLine or "",
                "parent_pid": p.ParentPid,
                "parent_name": "",
                "image_path": p.ImageFileName or "",
            }
            source_name = detail["name"]

        elif evt.Type == 10:  # Network connect
            n = evt.u.Net
            source_pid = n.ProcessId
            if n.IpVersion == 4:
                remote_ip = _ip_v4_to_str(n.RemoteIpV4)
            else:
                remote_ip = socket.inet_ntop(socket.AF_INET6, bytes(n.RemoteIpV6))
            detail = {
                "pid": n.ProcessId,
                "remote_ip": remote_ip,
                "remote_port": n.RemotePort,
                "local_port": n.LocalPort,
                "status": "PRE_CONNECT",
                "process_name": "",
            }

        elif evt.Type in (1, 2, 3, 4):  # File events
            f = evt.u.File
            source_pid = f.ProcessId
            ext = os.path.splitext(f.FilePath)[1].lower() if f.FilePath else ""
            detail = {
                "path": f.FilePath or "",
                "extension": ext,
                "size_bytes": f.FileSize,
                "desired_access": f.DesiredAccess,
                "in_sensitive_path": False,
                "blocking": True,  # This is a pre-op intercept
            }

        # Create event with verdict support
        py_event = SecurityEvent(
            session_id=self.session_id,
            event_type=event_type,
            source_pid=source_pid,
            source_name=source_name,
            detail=detail,
            risk_level=RiskLevel.PENDING,
        )
        # Add verdict synchronization
        py_event.verdict_event = threading.Event()
        py_event.verdict_value = 0  # Default: allow

        return py_event

    def stop(self):
        self._stop.set()
        if self._bridge:
            self._bridge.AipDisconnect()
