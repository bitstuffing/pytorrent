"""HTTP Range server that exposes torrent files as seekable streams.

Media players such as ExoPlayer, VLC, and ffmpeg can request
``http://127.0.0.1:<port>/<file>`` with a ``Range`` header.  Every request
moves the piece cursor to the requested byte offset, so seeking downloads that
region first instead of waiting for the whole file.

Only the standard library is used.
"""

import mimetypes
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

import config

VIDEO_EXTENSIONS = (
    ".mp4", ".mkv", ".avi", ".mov", ".m4v", ".webm", ".ts", ".mpg", ".mpeg",
    ".flv", ".wmv", ".ogv", ".m2ts",
)
AUDIO_EXTENSIONS = (".mp3", ".flac", ".ogg", ".m4a", ".aac", ".wav", ".opus")


def _setting(handler, name, default):
    settings = getattr(handler, "settings", None)
    if settings is not None:
        if isinstance(settings, dict):
            value = settings.get(name)
            if value is not None:
                return value
        else:
            value = getattr(settings, name, None)
            if value is not None:
                return value
    return default


def guess_type(name):
    ctype, _ = mimetypes.guess_type(name)
    return ctype or "application/octet-stream"


def parse_range(header, size):
    """Parse a single ``bytes=`` range.  Returns (start, end) or None."""
    if not header:
        return None
    header = header.strip()
    if not header.lower().startswith("bytes="):
        return None
    spec = header[6:].split(",")[0].strip()
    if "-" not in spec:
        return None
    first, _, last = spec.partition("-")
    first = first.strip()
    last = last.strip()
    try:
        if first == "":
            if last == "":
                return None
            length = int(last)
            if length <= 0:
                return None
            start = max(0, size - length)
            return start, size - 1
        start = int(first)
        end = int(last) if last else size - 1
    except ValueError:
        return None
    if start < 0 or start >= size:
        return None
    end = min(end, size - 1)
    if end < start:
        return None
    return start, end


class _StreamHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, app):
        self.app = app
        super().__init__(address, _StreamRequestHandler)


class _StreamRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def app(self):
        return self.server.app

    def log_message(self, fmt, *args):
        self.app.handler.console.log("[dim]http: " + (fmt % args) + "[/]")

    # -- routes ----------------------------------------------------------
    def do_HEAD(self):
        self._serve(head_only=True)

    def do_GET(self):
        self._serve(head_only=False)

    def _resolve(self):
        app = self.app
        app._sync_files()
        path = unquote(urlparse(self.path).path)
        if path in ("", "/", "/index"):
            return None
        if path == "/status":
            return "status"
        parts = [part for part in path.split("/") if part]
        if len(parts) == 1:
            token = parts[0]
            if token.isdigit():
                index = int(token)
                if 0 <= index < len(app.files):
                    return index
        if len(parts) >= 2 and parts[0] == "files" and parts[1].isdigit():
            index = int(parts[1])
            if 0 <= index < len(app.files):
                return index
        # Single-file torrents expose their only file at "/".
        if len(app.files) == 1:
            return 0
        return -1

    def _serve(self, head_only):
        target = self._resolve()
        try:
            if target is None:
                self._send_index()
            elif target == "status":
                self._send_status()
            elif target == -1:
                self.send_error(404, "file not found")
            else:
                self._send_file(target, head_only)
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            pass

    # -- responses -------------------------------------------------------
    def _send_index(self):
        app = self.app
        links = []
        for index, file in enumerate(app.files):
            links.append(
                f'<li><a href="/{index}">{file["path"]}</a> '
                f'({file["length"]} bytes)</li>'
            )
        body = (
            "<html><body><h1>"
            + _escape(app.handler.name)
            + "</h1><ul>"
            + "".join(links)
            + f'</ul><p><a href="/{app.file_index}">play default</a></p>'
            + "</body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_status(self):
        app = self.app
        pm = app.handler.pm
        body = (
            '{"pieces": %d, "total": %d, "peers": %d, "complete": %s}'
            % (
                pm.verified_count(),
                pm.total_pieces,
                len(app.handler.peers),
                "true" if pm.is_complete() else "false",
            )
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, index, head_only):
        app = self.app
        file = app.files[index]
        size = file["length"]
        name = file["path"]
        if size <= 0:
            self.send_error(404, "empty file")
            return

        range_header = self.headers.get("Range")
        rng = parse_range(range_header, size)
        if rng is None:
            if range_header:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            start, end = 0, size - 1
            status = 200
        else:
            start, end = rng
            status = 206

        length = end - start + 1
        global_start = file["offset"] + start

        # Move the picker to the play position before waiting for data.
        app.handler.pm.set_cursor_for_byte(global_start)

        self.send_response(status)
        self.send_header("Content-Type", guess_type(name))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if head_only:
            return

        # Wait for the first piece so the player receives bytes immediately.
        app.handler.pm.wait_for_piece(
            global_start // app.handler.piece_length,
            _setting(app.handler, "stream_prebuffer_timeout",
                     config.STREAM_PREBUFFER_TIMEOUT),
        )

        self.wfile.flush()
        offset = start
        chunk = int(_setting(
            app.handler, "stream_chunk_size", config.STREAM_CHUNK_SIZE
        ))
        read_timeout = _setting(
            app.handler, "stream_read_timeout", config.STREAM_READ_TIMEOUT
        )
        while offset <= end:
            take = min(chunk, end - offset + 1)
            try:
                data = app.handler.read_file_range(
                    index, offset, take, read_timeout
                )
            except (TimeoutError, ValueError):
                # Do not pretend the response was complete.
                self.close_connection = True
                return
            if not data:
                break
            self.wfile.write(data)
            offset += len(data)


class TorrentStreamServer:
    def __init__(self, handler, port=None, file_index=None, host="127.0.0.1"):
        self.handler = handler
        self.host = host
        self.port = (
            port if port is not None
            else int(_setting(handler, "server_port", config.SERVER_PORT))
        )
        self._requested_file_index = file_index
        info = getattr(handler, "torrent_info", None)
        self.files = list(info["files"]) if info else []
        self.file_index = self._pick_file(file_index) if self.files else 0
        self.httpd = None
        self.thread = None

    def _sync_files(self):
        if self.files:
            return
        info = getattr(self.handler, "torrent_info", None)
        if not info:
            return
        files = info.get("files") or []
        if files:
            self.files = list(files)
            self.file_index = self._pick_file(self._requested_file_index)

    def _pick_file(self, file_index):
        if file_index is not None:
            if not 0 <= file_index < len(self.files):
                raise IndexError(f"file index {file_index} out of range")
            return file_index
        best = None
        for index, file in enumerate(self.files):
            name = file["path"].lower()
            if name.endswith(VIDEO_EXTENSIONS) and file["length"] > 0:
                if best is None or file["length"] > self.files[best]["length"]:
                    best = index
        if best is not None:
            return best
        for index, file in enumerate(self.files):
            name = file["path"].lower()
            if name.endswith(AUDIO_EXTENSIONS) and file["length"] > 0:
                if best is None or file["length"] > self.files[best]["length"]:
                    best = index
        return best if best is not None else 0

    def start(self):
        if self.httpd is not None:
            return self
        self.httpd = _StreamHTTPServer((self.host, self.port), self)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True
        )
        self.thread.start()
        return self

    def url(self, file_index=None):
        self._sync_files()
        index = self.file_index if file_index is None else file_index
        return f"http://{self.host}:{self.port}/{index}"

    def stop(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None


def _escape(text):
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
