"""Multi-torrent coordinator with scheduling, settings, and shared limits."""

import threading
import time
from time import monotonic
from types import MappingProxyType

from rich.console import Console

import config
import session as session_state
from ratelimiter import CompositeRateLimiter, RateLimiter
from utp import UTPListener
from settings import CLI_ALIASES, Settings
from torrenthandler import TorrentHandler, _kbps_to_bytes


class _TorrentRecord:
    def __init__(self, handler, path, file_index, download_only):
        self.handler = handler
        self.path = path
        self.file_index = file_index
        self.download_only = download_only
        self.started = False
        self.user_paused = False
        self.error = None


class TorrentManager:
    """Owns several TorrentHandler instances and their shared settings."""

    def __init__(self, settings=None, console=None):
        self.settings = settings if settings is not None else Settings.from_config(config)
        self.settings.clamp()
        self.console = console or Console()
        self._lock = threading.RLock()
        self._connection_lock = threading.Lock()
        self._connection_count = 0
        self._handlers = {}
        self._records = {}
        self._torrent_limiters = {}
        self._selected_id = None
        self._running = False
        self._started_at = None
        self._monitor_thread = None
        self.stop_event = threading.Event()
        self.download_limiter = RateLimiter(
            _kbps_to_bytes(self.settings.download_rate_limit_kbps)
        )
        self.upload_limiter = RateLimiter(
            _kbps_to_bytes(self.settings.upload_rate_limit_kbps)
        )
        self._utp_listener = None
        self._utp_accept_thread = None

    @property
    def global_download_limiter(self):
        return self.download_limiter

    @property
    def global_upload_limiter(self):
        return self.upload_limiter

    @property
    def handlers(self):
        with self._lock:
            return MappingProxyType(self._handlers)

    @property
    def selected_id(self):
        with self._lock:
            return self._selected_id

    def _unique_id(self, base):
        candidate = base
        suffix = 2
        while candidate in self._handlers:
            candidate = f"{base}-{suffix}"
            suffix += 1
        return candidate

    def _rate_bytes(self, value):
        return _kbps_to_bytes(value)

    # -- shared connection budget ----------------------------------------
    def try_acquire_connection(self):
        """Reserve one slot of the manager-wide connection budget."""
        limit = max(1, int(self.settings.max_total_connections))
        with self._connection_lock:
            if self._connection_count >= limit:
                return False
            self._connection_count += 1
            return True

    def release_connection(self, count=1):
        """Return reserved connection slots to the budget."""
        try:
            count = max(0, int(count))
        except (TypeError, ValueError):
            count = 0
        with self._connection_lock:
            self._connection_count = max(0, self._connection_count - count)
            return self._connection_count

    def active_connections(self):
        with self._connection_lock:
            return self._connection_count

    def _ensure_utp_listener(self):
        if self._utp_listener is not None:
            return self._utp_listener
        if not getattr(self.settings, "enable_utp", getattr(config, "ENABLE_UTP", False)):
            return None
        port = int(getattr(self.settings, "utp_port", 0) or 0)
        if port <= 0:
            port = config.TORRENT_PORT_RANGE[0]
        try:
            listener = UTPListener(port=port).start()
        except OSError as exc:
            self.console.log(f"[yellow]Shared uTP listener unavailable on UDP {port}: {exc}[/]")
            return None
        self._utp_listener = listener
        self._utp_accept_thread = threading.Thread(
            target=self._accept_utp_loop, daemon=True, name="pytorrent-utp-accept"
        )
        self._utp_accept_thread.start()
        self.console.log(f"[cyan]Shared uTP listener on UDP {listener.port}[/]")
        return listener

    def _accept_utp_loop(self):
        listener = self._utp_listener
        while listener is not None and not self.stop_event.is_set():
            adapter = listener.accept(timeout=0.5)
            if adapter is None:
                continue
            threading.Thread(
                target=self._route_utp_connection,
                args=(adapter,),
                daemon=True,
            ).start()

    def _route_utp_connection(self, adapter):
        try:
            adapter.settimeout(10)
            # Read BitTorrent handshake
            buf = b""
            while len(buf) < 68:
                chunk = adapter.recv(68 - len(buf))
                if not chunk:
                    adapter.close()
                    return
                buf += chunk
            if buf[0] != 19:
                adapter.close()
                return
            info_hash = buf[28:48]
            handler = None
            with self._lock:
                for record in self._records.values():
                    allowed = getattr(record.handler, "allowed_info_hashes", None) or [record.handler.info_hash]
                    if info_hash in allowed:
                        handler = record.handler
                        break
            if handler is None:
                adapter.close()
                return
            handler.accept_utp_socket(adapter, buf, adapter.getpeername())
        except Exception:
            try:
                adapter.close()
            except Exception:
                pass

    def add(self, path, file_index=None, download_only=False, paused=False,
            sequential=None):
        per_download = RateLimiter(
            self._rate_bytes(self.settings.download_rate_limit_kbps)
        )
        per_upload = RateLimiter(
            self._rate_bytes(self.settings.upload_rate_limit_kbps)
        )
        download = CompositeRateLimiter(
            [self.download_limiter, per_download]
        )
        upload = CompositeRateLimiter([self.upload_limiter, per_upload])
        handler = TorrentHandler(
            path,
            console=self.console,
            settings=self.settings,
            download_limiter=download,
            upload_limiter=upload,
            manager=self,
            sequential=sequential,
        )
        handler.per_torrent_download_limiter = per_download
        handler.per_torrent_upload_limiter = per_upload
        handler.file_index = file_index
        handler.download_only = bool(download_only)
        handler._external_utp_listener = True
        with self._lock:
            torrent_id = self._unique_id(handler.id)
            handler.id = torrent_id
            record = _TorrentRecord(handler, path, file_index, download_only)
            if paused:
                record.user_paused = True
                handler.pause()
            self._handlers[torrent_id] = handler
            self._records[torrent_id] = record
            self._torrent_limiters[torrent_id] = (per_download, per_upload)
            if self._selected_id is None:
                self._selected_id = torrent_id
            if self._running and not paused:
                self._promote_queued_locked()
            return torrent_id

    def _active_downloads_locked(self):
        active = 0
        for record in self._records.values():
            if (
                record.started
                and not record.user_paused
                and not self._record_error(record)
                and not record.handler.pm.is_complete()
            ):
                active += 1
        return active

    @staticmethod
    def _record_error(record):
        return record.error or getattr(record.handler, "error", None)

    def _promote_queued_locked(self):
        if not self._running:
            return
        limit = max(1, int(self.settings.max_active_downloads))
        active = self._active_downloads_locked()
        for torrent_id, record in list(self._records.items()):
            if active >= limit:
                break
            if record.started or record.user_paused or self._record_error(record):
                continue
            handler = record.handler
            try:
                handler.start()
                record.started = True
                record.error = None
                if not handler.pm.is_complete():
                    active += 1
            except Exception as exc:
                record.error = str(exc)
                record.started = False
                try:
                    handler.error = str(exc)
                except Exception:
                    pass

    def _monitor_loop(self):
        while not self.stop_event.wait(0.5):
            with self._lock:
                if not self._running:
                    return
                self._promote_queued_locked()

    def start(self):
        with self._lock:
            if self._running:
                return self
            self._running = True
            self.stop_event.clear()
            if self._started_at is None:
                self._started_at = monotonic()
            self._ensure_utp_listener()
            self._promote_queued_locked()
            if self._monitor_thread is None or not self._monitor_thread.is_alive():
                self._monitor_thread = threading.Thread(
                    target=self._monitor_loop,
                    daemon=True,
                    name="pytorrent-manager",
                )
                self._monitor_thread.start()
            return self

    def stop(self):
        with self._lock:
            self._running = False
            self.stop_event.set()
            records = list(self._records.values())
            monitor = self._monitor_thread
            self._monitor_thread = None
            utp_listener = self._utp_listener
            utp_thread = self._utp_accept_thread
            self._utp_listener = None
            self._utp_accept_thread = None
        for record in records:
            handler = record.handler
            if record.started or handler._started_at is not None:
                try:
                    handler.stop()
                except Exception:
                    pass
            record.started = False
        if utp_listener is not None:
            try:
                utp_listener.stop()
            except Exception:
                pass
        if (
            utp_thread is not None
            and utp_thread is not threading.current_thread()
            and utp_thread.is_alive()
        ):
            utp_thread.join(timeout=1.0)
        if (
            monitor is not None
            and monitor is not threading.current_thread()
            and monitor.is_alive()
        ):
            monitor.join(timeout=1.0)

    def wait(self, timeout=None):
        deadline = None if timeout is None else monotonic() + timeout
        while True:
            if self.stop_event.is_set():
                with self._lock:
                    handlers = list(self._handlers.values())
                return all(handler.pm.is_complete() for handler in handlers)
            with self._lock:
                handlers = list(self._handlers.values())
                if not handlers:
                    return True
                if self._running:
                    self._promote_queued_locked()
            if all(handler.pm.is_complete() for handler in handlers):
                return True
            if deadline is not None and monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def remove(self, torrent_id):
        with self._lock:
            record = self._records.pop(torrent_id, None)
            if record is None:
                return False
            self._handlers.pop(torrent_id, None)
            self._torrent_limiters.pop(torrent_id, None)
            if self._selected_id == torrent_id:
                self._selected_id = next(iter(self._handlers), None)
            handler = record.handler
            was_started = record.started or handler._started_at is not None
            record.started = False
        if was_started:
            try:
                handler.stop()
            except Exception:
                pass
        with self._lock:
            self._promote_queued_locked()
        return True

    def pause(self, torrent_id=None):
        if torrent_id is None:
            torrent_id = self.selected_id
        with self._lock:
            record = self._records.get(torrent_id)
            if record is None:
                return False
            record.user_paused = True
            record.handler.pause()
            record.started = False
            self._promote_queued_locked()
            return True

    def resume(self, torrent_id=None):
        if torrent_id is None:
            torrent_id = self.selected_id
        with self._lock:
            record = self._records.get(torrent_id)
            if record is None:
                return False
            record.user_paused = False
            self._promote_queued_locked()
            return True

    def set_setting(self, name, value):
        if value is None:
            return False
        canonical = str(name).strip().lstrip("-").replace("-", "_")
        canonical = CLI_ALIASES.get(canonical, canonical)
        if canonical not in self.settings.to_dict():
            return False
        self.settings.apply_overrides({canonical: value})
        if canonical == "download_rate_limit_kbps":
            rate = self._rate_bytes(self.settings.download_rate_limit_kbps)
            self.download_limiter.configure(rate)
            with self._lock:
                for per_download, _ in self._torrent_limiters.values():
                    per_download.configure(rate)
        elif canonical == "upload_rate_limit_kbps":
            rate = self._rate_bytes(self.settings.upload_rate_limit_kbps)
            self.upload_limiter.configure(rate)
            with self._lock:
                for _, per_upload in self._torrent_limiters.values():
                    per_upload.configure(rate)
        elif canonical == "max_active_downloads":
            with self._lock:
                self._promote_queued_locked()
        return True

    def save_settings(self, path=None):
        return self.settings.save(path)

    # -- sequential mode -------------------------------------------------
    def _handler_for(self, torrent_id):
        if torrent_id is None:
            torrent_id = self.selected_id
        with self._lock:
            return self._handlers.get(torrent_id)

    def set_sequential(self, torrent_id=None, enabled=True):
        handler = self._handler_for(torrent_id)
        if handler is None:
            return False
        setter = getattr(handler, "set_sequential", None)
        if not callable(setter):
            return False
        setter(enabled)
        return True

    def toggle_sequential(self, torrent_id=None):
        handler = self._handler_for(torrent_id)
        if handler is None:
            return False
        toggler = getattr(handler, "toggle_sequential", None)
        if not callable(toggler):
            return False
        toggler()
        return True

    # -- session persistence ---------------------------------------------
    def _session_target(self, path=None):
        if path:
            return path
        configured = getattr(self.settings, "session_path", None)
        if configured:
            return configured
        return session_state.DEFAULT_SESSION_PATH

    def save_session(self, path=None):
        """Write the current torrents and their state as a JSON session."""
        target = self._session_target(path)
        with self._lock:
            items = list(self._records.items())
        torrents = []
        for _torrent_id, record in items:
            handler = record.handler
            torrents.append({
                "source": record.path,
                "paused": bool(record.user_paused),
                "sequential": bool(getattr(handler, "sequential", False)),
                "file_index": record.file_index,
                "download_only": bool(record.download_only),
            })
        return session_state.save_session(
            target, torrents, settings_path=self.settings.config_path
        )

    def load_session(self, path=None):
        """Add torrents recorded in a session file and return their ids."""
        target = self._session_target(path)
        data = session_state.load_session(target)
        added = []
        for entry in data.get("torrents", []):
            torrent_id = self.add(
                entry["source"],
                file_index=entry.get("file_index"),
                download_only=bool(entry.get("download_only", False)),
                paused=bool(entry.get("paused", False)),
                sequential=bool(entry.get("sequential", False)),
            )
            added.append(torrent_id)
        return added

    def get_handler(self, torrent_id):
        with self._lock:
            return self._handlers.get(torrent_id)

    def select(self, torrent_id):
        with self._lock:
            if torrent_id not in self._handlers:
                return False
            self._selected_id = torrent_id
            return True

    def select_next(self):
        with self._lock:
            ids = list(self._handlers)
            if not ids:
                return None
            if self._selected_id in ids:
                index = (ids.index(self._selected_id) + 1) % len(ids)
            else:
                index = 0
            self._selected_id = ids[index]
            return self._selected_id

    def select_prev(self):
        with self._lock:
            ids = list(self._handlers)
            if not ids:
                return None
            if self._selected_id in ids:
                index = (ids.index(self._selected_id) - 1) % len(ids)
            else:
                index = 0
            self._selected_id = ids[index]
            return self._selected_id

    def _state_for(self, record):
        if self._record_error(record):
            return "Error"
        if record.user_paused:
            return "Paused"
        if not record.started:
            return "Queued"
        handler = record.handler
        if getattr(handler, "_paused", False):
            return "Paused"
        if handler.pm.is_complete():
            return "Seeding"
        if handler.stop_event.is_set():
            return "Paused"
        if getattr(handler, "metadata_pending", False):
            return "Fetching metadata"
        return "Downloading"

    def status_snapshot(self):
        with self._lock:
            items = list(self._records.items())
            selected = self._selected_id
            settings_dict = self.settings.to_dict()
            started_at = self._started_at
            handler_ids = set(self._handlers)
            selected_handler = self._handlers.get(selected)
        downloads = []
        modes = {}
        total_download_rate = 0
        total_upload_rate = 0
        total_downloaded = 0
        total_uploaded = 0
        active = 0
        for torrent_id, record in items:
            handler = record.handler
            entry = handler._status_entry(selected=(torrent_id == selected))
            state = self._state_for(record)
            entry["id"] = torrent_id
            entry["state"] = state
            entry["error"] = self._record_error(record)
            entry["selected"] = torrent_id == selected
            downloads.append(entry)
            modes[torrent_id] = getattr(
                handler, "mode_name",
                "Sequential" if getattr(handler, "sequential", False)
                else "Streaming",
            )
            total_download_rate += entry["download_rate"]
            total_upload_rate += entry["upload_rate"]
            total_downloaded += entry["downloaded"]
            total_uploaded += int(getattr(handler, "_uploaded_bytes", 0) or 0)
            if state in ("Downloading", "Seeding", "Fetching metadata"):
                active += 1
        elapsed = (
            max(0.0, monotonic() - started_at)
            if started_at is not None else 0.0
        )
        selected_id = selected if selected in handler_ids else None
        if selected_id is None:
            selected_handler = None
        if selected_handler is not None:
            selected_sequential = bool(getattr(selected_handler, "sequential", False))
            selected_mode = getattr(
                selected_handler, "mode_name",
                "Sequential" if selected_sequential else "Streaming",
            )
        else:
            selected_sequential = False
            selected_mode = "-"
        ratio = (
            total_uploaded / float(total_downloaded)
            if total_downloaded > 0 else 0.0
        )
        return {
            "schema": 1,
            "global": {
                "download_rate": int(total_download_rate),
                "upload_rate": int(total_upload_rate),
                "downloaded": int(total_downloaded),
                "uploaded": int(total_uploaded),
                "active": int(active),
                "total": len(downloads),
                "elapsed_seconds": elapsed,
            },
            "downloads": downloads,
            "settings": settings_dict,
            "selected_id": selected_id,
            "sequential": selected_sequential,
            "mode": selected_mode,
            "modes": modes,
            "ratio": ratio,
            "session_path": getattr(self.settings, "session_path", ""),
            "connections": self.active_connections(),
        }
