"""Terminal dashboard used by the PyTorrent CLI and handlers."""

import threading
from collections import deque
from datetime import datetime

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


_STATE_STYLES = {
    "Downloading": "green",
    "Seeding": "cyan",
    "Fetching metadata": "magenta",
    "Paused": "yellow",
    "Queued": "dim",
    "Error": "red",
}

KEY_COMMANDS = {
    "q": "quit",
    "Q": "quit",
    "d": "toggle_details",
    "D": "toggle_details",
    "s": "toggle_settings",
    "S": "toggle_settings",
    "j": "select_next",
    "\x1b[B": "select_next",
    "k": "select_prev",
    "\x1b[A": "select_prev",
    "p": "pause",
    "P": "pause",
    "r": "resume",
    "R": "resume",
    "x": "remove",
    "X": "remove",
    "[": "set_download_rate",
    "]": "set_upload_rate",
    "c": "set_max_connections",
    "t": "set_starved_interval",
}

KEY_HELP = (
    "q quit | d details | s settings | j/k select | p pause | r resume | "
    "x remove | [ download rate | ] upload rate | c connections | t starved"
)


def _as_float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def format_bytes(value):
    """Format a byte count using binary units."""
    number = _as_float(value)
    if number is None or number < 0:
        return "--"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    index = 0
    while number >= 1024 and index < len(units) - 1:
        number /= 1024
        index += 1
    if index == 0:
        return f"{int(number)} {units[index]}"
    return f"{number:.1f} {units[index]}"


def format_rate(value):
    return f"{format_bytes(value)}/s"


def format_rate_short(value):
    """Compact rate for the download rows, e.g. 1.2M/s or 340K/s."""
    number = _as_float(value)
    if number is None or number < 0:
        return "--"
    if number < 1024:
        return f"{int(number)}B/s"
    units = ("K", "M", "G", "T", "P")
    index = 0
    number /= 1024
    while number >= 1024 and index < len(units) - 1:
        number /= 1024
        index += 1
    digits = 0 if number >= 10 else 1
    return f"{number:.{digits}f}{units[index]}/s"


def format_eta(seconds):
    value = _as_float(seconds)
    if value is None:
        return "--"
    value = int(max(0, value))
    if value >= 86400:
        days, remainder = divmod(value, 86400)
        return f"{days}d{remainder // 3600:02d}h"
    if value >= 3600:
        return f"{value // 3600}h{value % 3600 // 60:02d}m"
    if value >= 60:
        return f"{value // 60}m{value % 60:02d}s"
    return f"{value}s"


def format_elapsed(seconds):
    value = _as_float(seconds)
    if value is None:
        return "--"
    value = int(max(0, value))
    days, remainder = divmod(value, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    clock = f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{days}d {clock}" if days else clock


def progress_bar(progress, width=10):
    fraction = _as_float(progress, 0.0)
    fraction = min(1.0, max(0.0, fraction))
    filled = int(fraction * width)
    return "\u2588" * filled + "\u2591" * (width - filled)


def _progress_cell(progress):
    fraction = min(1.0, max(0.0, _as_float(progress, 0.0)))
    cell = Text()
    cell.append(progress_bar(fraction), style="green")
    cell.append(f" {fraction * 100:5.1f}%", style="dim")
    return cell


def _shorten(value, limit):
    text = str(value)
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def _is_fetching_metadata(state):
    """True while a magnet link waits for metadata (BEP-9)."""
    return str(state or "").strip().lower().startswith("fetching metadata")


def _state_style(state):
    """Resolve a state label to its style, tolerating case differences."""
    if state in _STATE_STYLES:
        return _STATE_STYLES[state]
    lowered = str(state or "").strip().lower()
    for label, style in _STATE_STYLES.items():
        if label.lower() == lowered:
            return style
    if lowered.startswith("fetching metadata"):
        return _STATE_STYLES["Fetching metadata"]
    return ""


def _display_size(download):
    """Size cell value; unknown magnet sizes render as '--' instead of '0 B'."""
    size = download.get("size")
    if _is_fetching_metadata(download.get("state")):
        number = _as_float(size)
        if number is None or number <= 0:
            return "--"
    return format_bytes(size)


def _display_pieces(download):
    """Piece counter cell value; '0/0' is noise while metadata is unknown."""
    pieces = download.get("pieces")
    text = str(pieces) if pieces not in (None, "") else ""
    if _is_fetching_metadata(download.get("state")) and text in ("", "0", "0/0"):
        return "-"
    return text or "-"


def _is_snapshot(value):
    return isinstance(value, dict) and isinstance(value.get("downloads"), list)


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
    """Compact eMule-like terminal dashboard with downloads, details and logs."""

    _is_dashboard = True

    def __init__(self, max_logs=12, refresh_per_second=4):
        self.console = Console()
        self._logs = _LogBuffer(max_logs)
        self._live = None
        self._live_lock = threading.RLock()
        self._refresh_per_second = refresh_per_second
        self._status_provider = None
        self._command_handler = None
        self._worker = None
        self._downloads = []
        self._download_ids = []
        self._selected_id = None
        self._show_details = True
        self._show_settings = False

    def set_status_provider(self, provider):
        self._status_provider = provider

    def set_command_handler(self, handler):
        self._command_handler = handler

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

    def _render_summary(self, stats):
        stats = stats or {}
        line = Text()

        def add(label, value, style=""):
            if line.plain:
                line.append("   ", style="dim")
            line.append(f"{label} ", style="dim")
            line.append(str(value), style=style)

        active = stats.get("active", 0)
        total = stats.get("total", 0)
        add("Active", f"{active}/{total}", "bold")
        add("Down", format_rate(stats.get("download_rate")), "green")
        add("Up", format_rate(stats.get("upload_rate")), "yellow")
        add("Downloaded", format_bytes(stats.get("downloaded")))
        add("Uploaded", format_bytes(stats.get("uploaded")))
        add("Elapsed", format_elapsed(stats.get("elapsed_seconds")))
        return Panel(line, title="PyTorrent", border_style="cyan", padding=(0, 1))

    def _render_downloads(self, downloads):
        if not downloads:
            return Panel(
                Text("No downloads.", style="dim"),
                title="Downloads",
                border_style="blue",
                padding=(0, 1),
            )
        table = Table(
            box=box.SIMPLE_HEAD,
            expand=True,
            show_edge=False,
            pad_edge=False,
            padding=(0, 1),
        )
        table.add_column("", width=1, no_wrap=True)
        table.add_column("Name", no_wrap=True, overflow="ellipsis", min_width=14, max_width=26)
        table.add_column("Size", justify="right", no_wrap=True, min_width=10)
        table.add_column("Done", justify="right", no_wrap=True, min_width=10)
        table.add_column("Progress", no_wrap=True, min_width=17)
        table.add_column("Down", justify="right", no_wrap=True, min_width=7)
        table.add_column("Up", justify="right", no_wrap=True, min_width=7)
        table.add_column("Peers", justify="right", no_wrap=True, min_width=5)
        table.add_column("ETA", justify="right", no_wrap=True, min_width=6)
        table.add_column("State", no_wrap=True, min_width=11)
        table.add_column("Pieces", justify="right", no_wrap=True, min_width=10, max_width=11, overflow="ellipsis")
        table.add_column("MSE/Plain", justify="right", no_wrap=True, min_width=10, max_width=13, overflow="ellipsis")
        table.add_column("Error", no_wrap=True, overflow="ellipsis", min_width=8, max_width=16)

        for download in downloads:
            download_id = str(download.get("id"))
            selected = download_id == self._selected_id
            state = str(download.get("state") or "?")
            error = str(download.get("error") or "")
            marker = Text("\u25b6", style="bold cyan") if selected else Text(" ")
            name = Text(
                _shorten(download.get("name") or "?", 32),
                style="bold" if selected else "",
            )
            table.add_row(
                marker,
                name,
                _display_size(download),
                format_bytes(download.get("downloaded")),
                _progress_cell(download.get("progress")),
                format_rate_short(download.get("download_rate")),
                format_rate_short(download.get("upload_rate")),
                str(download.get("peers", 0)),
                format_eta(download.get("eta_seconds")),
                Text(state, style=_state_style(state)),
                _display_pieces(download),
                f"{download.get('mse') or '-'} | {download.get('plain') or '-'}",
                Text(error if error else "-", style="red" if error else "dim"),
                style="bold" if selected else None,
            )
        return Panel(
            table,
            title=f"Downloads ({len(downloads)})",
            border_style="blue",
            padding=(0, 1),
        )

    def _render_details(self, download):
        state = str(download.get("state") or "?")
        error = str(download.get("error") or "")
        fields = [
            ("ID", str(download.get("id") or "-"), ""),
            ("Name", str(download.get("name") or "-"), ""),
            ("State", state, _state_style(state)),
            ("Progress", _progress_cell(download.get("progress")), ""),
            ("Size", _display_size(download), ""),
            ("Downloaded", format_bytes(download.get("downloaded")), ""),
            ("Down rate", format_rate(download.get("download_rate")), "green"),
            ("Up rate", format_rate(download.get("upload_rate")), "yellow"),
            ("Peers", str(download.get("peers", 0)), ""),
            ("ETA", format_eta(download.get("eta_seconds")), ""),
            ("Pieces", _display_pieces(download), "cyan"),
            ("MSE", str(download.get("mse") or "-"), ""),
            ("Plain", str(download.get("plain") or "-"), ""),
            ("Error", error if error else "-", "red" if error else "dim"),
        ]
        table = Table.grid(padding=(0, 1), expand=True)
        table.add_column(style="dim", no_wrap=True)
        table.add_column(overflow="ellipsis", no_wrap=True)
        table.add_column(style="dim", no_wrap=True)
        table.add_column(overflow="ellipsis", no_wrap=True)
        for index in range(0, len(fields), 2):
            row = []
            for label, value, style in fields[index : index + 2]:
                row.append(Text(label))
                row.append(value if isinstance(value, Text) else Text(str(value), style=style))
            if len(row) < 4:
                row.extend([Text(""), Text("")])
            table.add_row(*row)
        title = f"Details \u2014 {_shorten(download.get('name') or download.get('id') or '?', 48)}"
        return Panel(table, title=title, border_style="green", padding=(0, 1))

    def _render_settings(self, settings):
        settings = settings or {}
        if not settings:
            body = Text("No settings available.", style="dim")
        else:
            table = Table.grid(padding=(0, 1), expand=True)
            for _ in range(3):
                table.add_column(style="dim", no_wrap=True, overflow="ellipsis")
                table.add_column(no_wrap=True, overflow="ellipsis")
            items = sorted(settings.items())
            for index in range(0, len(items), 3):
                row = []
                for key, value in items[index : index + 3]:
                    row.append(Text(str(key)))
                    row.append(Text(str(value)))
                while len(row) < 6:
                    row.append(Text(""))
                table.add_row(*row)
            body = table
        return Panel(body, title="Settings", border_style="magenta", padding=(0, 1))

    def _selected_download(self, downloads):
        for download in downloads:
            if str(download.get("id")) == self._selected_id:
                return download
        return downloads[0] if downloads else None

    def _update_selection(self, snapshot, downloads):
        ids = [
            str(download.get("id"))
            for download in downloads
            if download.get("id") is not None
        ]
        self._download_ids = ids
        snapshot_selected = snapshot.get("selected_id")
        if snapshot_selected is not None:
            snapshot_selected = str(snapshot_selected)
        if self._selected_id not in ids:
            if snapshot_selected in ids:
                self._selected_id = snapshot_selected
            else:
                flagged = next(
                    (
                        str(download.get("id"))
                        for download in downloads
                        if download.get("selected") and download.get("id") is not None
                    ),
                    None,
                )
                self._selected_id = flagged if flagged in ids else (ids[0] if ids else None)

    def _render_snapshot(self, snapshot):
        downloads = [
            download
            for download in snapshot.get("downloads") or []
            if isinstance(download, dict)
        ]
        self._downloads = downloads
        self._update_selection(snapshot, downloads)
        parts = [
            self._render_summary(snapshot.get("global")),
            self._render_downloads(downloads),
        ]
        if self._show_details:
            selected = self._selected_download(downloads)
            if selected is not None:
                parts.append(self._render_details(selected))
        if self._show_settings:
            parts.append(self._render_settings(snapshot.get("settings")))
        parts.append(self._render_logs())
        return Group(*parts)

    def render(self):
        provider = self._status_provider
        if provider is None:
            return Group(
                Panel(Text("Starting...", style="dim"), title="Status"),
                self._render_logs(),
            )
        try:
            data = provider()
        except Exception as exc:
            return Group(
                Panel(Text(f"Status error: {exc}", style="red"), title="Status"),
                self._render_logs(),
            )
        if _is_snapshot(data):
            return self._render_snapshot(data)
        status = data if data is not None else Panel(
            Text("Starting...", style="dim"), title="Status"
        )
        return Group(status, self._render_logs())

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

    def _move_selection(self, step):
        ids = self._download_ids
        if not ids:
            return
        try:
            index = ids.index(self._selected_id)
        except ValueError:
            index = -1 if step > 0 else 0
        self._selected_id = ids[(index + step) % len(ids)]

    def _emit(self, command, payload=None):
        handler = self._command_handler
        if handler is None:
            return
        try:
            handler(command, payload)
        except Exception as exc:
            self.log(f"[red]Command {command} failed: {exc}[/]")

    def handle_key(self, char):
        """Handle a single key or escape sequence without blocking."""
        command = KEY_COMMANDS.get(char)
        if command is None:
            return False
        if command == "select_next":
            self._move_selection(1)
        elif command == "select_prev":
            self._move_selection(-1)
        elif command == "toggle_details":
            self._show_details = not self._show_details
        elif command == "toggle_settings":
            self._show_settings = not self._show_settings
        payload = (
            self._selected_id if command in ("pause", "resume", "remove") else None
        )
        self._emit(command, payload)
        self._refresh()
        return True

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
