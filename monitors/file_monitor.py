import os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from pipeline.events import EventBus, SecurityEvent, EventType
from config import SENSITIVE_PATHS


class AgentFileHandler(FileSystemEventHandler):
    def __init__(self, event_bus: EventBus, session_id: str):
        self.event_bus = event_bus
        self.session_id = session_id

    def _make_event(self, event_type: EventType, fs_event: FileSystemEvent) -> SecurityEvent:
        path = fs_event.src_path
        ext = os.path.splitext(path)[1].lower()
        in_sensitive = any(os.path.normpath(path).startswith(os.path.normpath(sp)) for sp in SENSITIVE_PATHS)
        size = 0
        try:
            if os.path.exists(path):
                size = os.path.getsize(path)
        except OSError:
            pass
        return SecurityEvent(
            session_id=self.session_id,
            event_type=event_type,
            detail={
                "path": path,
                "extension": ext,
                "size_bytes": size,
                "in_sensitive_path": in_sensitive,
            },
        )

    def on_created(self, event):
        if not event.is_directory:
            ev = self._make_event(EventType.FILE_CREATE, event)
            self.event_bus.publish(ev)

    def on_modified(self, event):
        if not event.is_directory:
            ev = self._make_event(EventType.FILE_MODIFY, event)
            self.event_bus.publish(ev)

    def on_moved(self, event):
        if not event.is_directory:
            ev = self._make_event(EventType.FILE_RENAME, event)
            ev.detail["dest_path"] = event.dest_path
            self.event_bus.publish(ev)

    def on_deleted(self, event):
        if not event.is_directory:
            ev = SecurityEvent(
                session_id=self.session_id,
                event_type=EventType.FILE_DELETE,
                detail={"path": event.src_path},
            )
            self.event_bus.publish(ev)


class FileMonitor:
    def __init__(self, event_bus: EventBus, session_id: str, watch_paths: list[str]):
        self.observer = Observer()
        self.handler = AgentFileHandler(event_bus, session_id)
        self.watch_paths = watch_paths

    def start(self):
        for path in self.watch_paths:
            if os.path.isdir(path):
                self.observer.schedule(self.handler, path, recursive=True)
        self.observer.daemon = True
        self.observer.start()

    def stop(self):
        self.observer.stop()
        self.observer.join(timeout=3)
