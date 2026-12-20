"""Terminal dashboard used by the PyTorrent CLI and handlers."""

import threading
from collections import deque
from datetime import datetime

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.text import Text


class _LogBuffer:
    """Thread-safe, bounded buffer of rendered log lines."""

    def __init__(self, max_entries):
        self._entries = deque(maxlen=max_entries)
        self._lock = threading.Lock()

    def add_line(self, line):
        with self._lock:
            self._entries.append(line)

    def add_message(self, message):
        line = Text()
        line.append(datetime.now().strftime("%H:%M:%S"), style="dim")
        line.append(" ")
        line.append(Text.from_markup(str(message)))
        self.add_line(line)

    def snapshot(self):
        with self._lock:
            return list(self._entries)


class _RefreshWorker:
    """Background thread that periodically refreshes the live dashboard."""

    def __init__(self, refresh, refresh_per_second):
        self._refresh = refresh
        self._interval = 1 / max(1, refresh_per_second)
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.0)

    def _run(self):
        while not self._stop_event.is_set():
            self._refresh()
            self._stop_event.wait(self._interval)


class Dashboard:
    """Terminal dashboard with a status panel and a scrolling log panel."""

    _is_dashboard = True

    def __init__(self, max_logs=18, refresh_per_second=4):
        self.console = Console()
        self._logs = _LogBuffer(max_logs)
        self._live = None
        self._live_lock = threading.Lock()
        self._refresh_per_second = refresh_per_second
        self._status_provider = None
        self._worker = None

    def set_status_provider(self, provider):
        self._status_provider = provider

    def log(self, message=""):
        self._logs.add_message(message)
        self._refresh()

    def print(self, *args, **kwargs):
        """Console.print-compatible entry point for renderable arguments."""
        if not args:
            self._refresh()
            return
        for arg in args:
            if isinstance(arg, str):
                if arg:
                    self.log(arg)
            else:
                self._log_renderable(arg)
        self._refresh()

    def _log_renderable(self, renderable):
        try:
            rendered_lines = self.console.render_lines(
                renderable, self.console.options
            )
        except Exception:
            self.log(str(renderable))
            return
        for rendered_line in rendered_lines:
            line = Text()
            for segment in rendered_line:
                line.append(segment.text, style=segment.style)
            self._logs.add_line(line)

    def _render_logs(self):
        lines = self._logs.snapshot()
        if not lines:
            lines = [Text("No logs yet.", style="dim")]
        return Panel(Group(*lines), title="Logs", border_style="blue")

    def _render_status(self):
        if self._status_provider is None:
            return Panel(Text("Starting...", style="dim"), title="Status")
        try:
            return self._status_provider()
        except Exception as exc:
            return Panel(Text(f"Status error: {exc}", style="red"), title="Status")

    def render(self):
        return Group(self._render_status(), self._render_logs())

    def refresh(self):
        self._refresh()

    def _refresh(self):
        with self._live_lock:
            live = self._live
            if live is None:
                return
            try:
                live.update(self.render(), refresh=True)
            except Exception:
                pass

    def start(self):
        with self._live_lock:
            live = Live(
                self.render(),
                console=self.console,
                refresh_per_second=self._refresh_per_second,
                transient=False,
            )
            self._live = live
            live.start()
        worker = _RefreshWorker(self._refresh, self._refresh_per_second)
        self._worker = worker
        worker.start()
        return self

    def stop(self):
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.stop()
        with self._live_lock:
            live = self._live
            self._live = None
            if live is not None:
                try:
                    live.stop()
                except Exception:
                    pass
