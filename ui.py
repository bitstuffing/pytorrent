import threading
from collections import deque
from datetime import datetime

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


class Dashboard:
    """Small terminal dashboard: status table + scrolling log panel."""

    _is_dashboard = True

    def __init__(self, max_logs=18, refresh_per_second=4):
        self.console = Console()
        self._logs = deque(maxlen=max_logs)
        self._lock = threading.Lock()
        self._live = None
        self._refresh_per_second = refresh_per_second
        self._status_provider = None

    def set_status_provider(self, provider):
        self._status_provider = provider

    def log(self, message=""):
        line = Text()
        line.append(datetime.now().strftime("%H:%M:%S"), style="dim")
        line.append(" ")
        line.append(Text.from_markup(str(message)))
        with self._lock:
            self._logs.append(line)
        self._refresh()

    def print(self, *args, **kwargs):
        # Compatibility with Console.print used by existing code.
        if not args:
            self._refresh()
            return
        for arg in args:
            if isinstance(arg, str):
                if arg:
                    self.log(arg)
            else:
                # Render rich objects (Table, Panel, etc.) into text lines.
                try:
                    for line in self.console.render_lines(arg, self.console.options):
                        text = Text()
                        for seg in line:
                            text.append(seg.text, style=seg.style)
                        with self._lock:
                            self._logs.append(text)
                except Exception:
                    self.log(str(arg))
        self._refresh()

    def _render_logs(self):
        with self._lock:
            lines = list(self._logs)
        if not lines:
            lines = [Text("No logs yet.", style="dim")]
        return Panel(Group(*lines), title="Logs", border_style="blue")

    def _render_status(self):
        if self._status_provider is None:
            return Panel(Text("Starting...", style="dim"), title="Status")
        try:
            return self._status_provider()
        except Exception as e:
            return Panel(Text(f"Status error: {e}", style="red"), title="Status")

    def render(self):
        return Group(self._render_status(), self._render_logs())

    def refresh(self):
        self._refresh()

    def _refresh(self):
        live = self._live
        if live is not None:
            try:
                live.update(self.render(), refresh=True)
            except Exception:
                pass

    def _refresh_loop(self):
        import time
        while self._live is not None:
            self._refresh()
            time.sleep(1 / max(1, self._refresh_per_second))

    def start(self):
        self._live = Live(
            self.render(),
            console=self.console,
            refresh_per_second=self._refresh_per_second,
            transient=False,
        )
        self._live.start()
        t = threading.Thread(target=self._refresh_loop, daemon=True)
        t.start()
        return self

    def stop(self):
        live = self._live
        self._live = None
        if live is not None:
            try:
                live.stop()
            except Exception:
                pass
