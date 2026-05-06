import threading
from rich.live import Live
from rich.table import Table
from rich.layout import Layout
from rich.panel import Panel
from rich.text import Text
from rich.console import Console
from pipeline.events import EventBus, RiskLevel
from session import AgentSession
from config import DASHBOARD_REFRESH_INTERVAL

RISK_COLORS = {
    RiskLevel.LOW: "green",
    RiskLevel.MEDIUM: "yellow",
    RiskLevel.HIGH: "red",
    RiskLevel.CRITICAL: "bold red",
    RiskLevel.PENDING: "dim",
}


class LiveDashboard:
    def __init__(self, event_bus: EventBus, session: AgentSession):
        self.event_bus = event_bus
        self.session = session
        self._stop = threading.Event()

    def _build_header(self) -> Panel:
        s = self.event_bus.stats
        text = Text()
        text.append(f" Session: {self.session.session_id}  ", style="bold")
        text.append(f"PID: {self.session.root_pid}  ", style="cyan")
        text.append(f"Tracking: {len(self.session.tracked_pids)} PIDs  ", style="cyan")
        text.append(f"| Files: {s['file']}  ", style="white")
        text.append(f"Procs: {s['process']}  ", style="white")
        text.append(f"Net: {s['network']}  ", style="white")
        text.append(f"| Reviewed: {s['reviewed']}  ", style="yellow")
        text.append(f"Bedrock calls: {s['bedrock_calls']}  ", style="yellow")
        text.append(
            f"Flagged: {s['flagged']}  ",
            style="bold red" if s["flagged"] else "green",
        )
        blocked = s.get("blocked", 0)
        if blocked:
            text.append(f"BLOCKED: {blocked}", style="bold red")
        return Panel(text, title="[bold blue]AIProtect Runtime Monitor[/bold blue]", border_style="blue")

    def _build_events_table(self) -> Table:
        table = Table(expand=True, show_lines=False, padding=(0, 1))
        table.add_column("Time", width=10, style="dim")
        table.add_column("Type", width=16)
        table.add_column("Source", width=18)
        table.add_column("Detail", ratio=1)
        table.add_column("Risk", width=10)
        table.add_column("Action", width=10)

        for ev in self.event_bus.get_recent(20):
            risk_style = RISK_COLORS.get(ev.risk_level, "white")
            d = ev.detail or {}

            if ev.event_type.value.startswith("file"):
                path = d.get("path", "")
                summary = f"...{path[-55:]}" if len(path) > 55 else path
            elif ev.event_type.value.startswith("process"):
                cmdline = d.get("cmdline", "")
                summary = cmdline[:60] if cmdline else d.get("name", "?")
            else:
                summary = f"{d.get('remote_ip', '?')}:{d.get('remote_port', '?')} ({d.get('status', '')})"

            # Determine action taken
            if ev.risk_level == RiskLevel.PENDING:
                action = Text("...", style="dim")
            elif ev.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL) and hasattr(ev, "verdict_event") and ev.verdict_event:
                action = Text("BLOCKED", style="bold red")
            elif ev.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                action = Text("BLOCKED", style="bold red")
            else:
                action = Text("ALLOWED", style="green")

            table.add_row(
                ev.timestamp.strftime("%H:%M:%S"),
                ev.event_type.value,
                ev.source_name or "-",
                summary,
                Text(ev.risk_level.value, style=risk_style),
                action,
            )
        return table

    def _build_verdicts(self) -> Panel:
        lines = []
        for ev in reversed(self.event_bus.get_recent(100)):
            if ev.bedrock_verdict and ev.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL, RiskLevel.MEDIUM):
                style = RISK_COLORS.get(ev.risk_level, "white")
                lines.append(
                    f"[{style}][{ev.risk_level.value}][/{style}] "
                    f"{ev.event_type.value}: {ev.bedrock_verdict}"
                )
                if len(lines) >= 6:
                    break
        content = "\n".join(lines) if lines else "[dim]No verdicts yet - waiting for Bedrock reviews...[/dim]"
        return Panel(content, title="[bold red]Bedrock Verdicts[/bold red]", border_style="red")

    def _build_layout(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(self._build_header(), name="header", size=3),
            Layout(self._build_events_table(), name="events", ratio=3),
            Layout(self._build_verdicts(), name="verdicts", size=10),
        )
        return layout

    def run(self):
        """Blocking call - runs until _stop is set."""
        console = Console()
        with Live(self._build_layout(), console=console, refresh_per_second=2) as live:
            while not self._stop.is_set():
                live.update(self._build_layout())
                self._stop.wait(DASHBOARD_REFRESH_INTERVAL)

    def stop(self):
        self._stop.set()
