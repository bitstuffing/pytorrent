"""Persistent runtime settings for PyTorrent."""

import dataclasses
import functools
import json
import os
from dataclasses import dataclass, fields
from typing import Mapping


BOOL_FIELDS = frozenset({
    "enable_dht",
    "enable_lsd",
    "enable_pex",
    "enable_encrypted",
    "enable_plain",
    "enable_utp",
    "log_mse_errors",
    "sequential",
})

FLOAT_FIELDS = frozenset({
    "ratio_limit",
})

STR_FIELDS = frozenset({
    "download_path",
    "config_path",
    "session_path",
})

CLI_ALIASES = {
    "download_rate": "download_rate_limit_kbps",
    "upload_rate": "upload_rate_limit_kbps",
    "max_connections": "max_connections_per_torrent",
    "starved_interval": "tracker_reannounce_interval",
    "numwant": "numwant_normal",
    "starved_numwant": "numwant_starved",
    "port": "server_port",
    "session": "session_path",
}


def _coerce_bool(value, default):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on", "enabled"):
            return True
        if text in ("0", "false", "no", "off", "disabled", ""):
            return False
        try:
            return bool(float(text))
        except ValueError:
            return default
    return default


def _coerce_int(value, default):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return default
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        try:
            return int(text, 10)
        except ValueError:
            try:
                number = float(text)
            except ValueError:
                return default
            if number != number or number in (float("inf"), float("-inf")):
                return default
            return int(number)
    return default


def _coerce_float(value, default):
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        result = float(value)
    elif isinstance(value, str):
        try:
            result = float(value.strip())
        except ValueError:
            return default
    else:
        return default
    if result != result or result in (float("inf"), float("-inf")):
        return default
    return result


def _coerce_str(value, default):
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return str(value)


class _ClassOrInstanceMethod:
    """Descriptor allowing ``Class.method(...)`` and ``instance.method(...)``."""

    def __init__(self, func):
        self._func = func
        functools.update_wrapper(self, func)

    def __get__(self, instance, owner):
        if instance is None:
            def call(*args, **kwargs):
                return self._func(owner(), *args, **kwargs)
            return call
        return self._func.__get__(instance, owner)


@dataclass
class Settings:
    download_rate_limit_kbps: int = 0
    upload_rate_limit_kbps: int = 0
    max_connections_per_torrent: int = 30
    max_total_connections: int = 120
    max_peers_per_torrent: int = 80
    max_active_downloads: int = 4
    tracker_reannounce_interval: int = 30
    tracker_min_interval: int = 60
    tracker_max_interval: int = 1800
    starved_peer_threshold: int = 3
    numwant_normal: int = 80
    numwant_starved: int = 100
    request_batch: int = 12
    max_inflight: int = 48
    max_inflight_endgame: int = 96
    piece_window: int = 256
    peer_idle_drop: int = 90
    connection_timeout: int = 15
    enable_dht: bool = True
    enable_lsd: bool = True
    enable_pex: bool = True
    enable_encrypted: bool = True
    enable_plain: bool = True
    log_mse_errors: bool = False
    download_path: str = "./downloads/"
    server_port: int = 8000
    stream_chunk_size: int = 524288
    stream_read_timeout: int = 120
    stream_prebuffer_timeout: int = 60
    config_path: str = "pytorrent-settings.json"
    ratio_limit: float = 0.0
    seed_time_limit: int = 0
    session_path: str = "pytorrent-session.json"
    enable_utp: bool = False
    utp_port: int = 0
    sequential: bool = False
    upload_slots: int = 4
    optimistic_unchoke_interval: int = 30

    def to_dict(self):
        return {field.name: getattr(self, field.name) for field in fields(self)}

    @_ClassOrInstanceMethod
    def from_dict(self, data=None):
        self._apply_values(data)
        self.clamp()
        return self

    @classmethod
    def from_config(cls, module):
        values = {}
        for field in fields(cls):
            attr = field.name.upper()
            if hasattr(module, attr):
                values[field.name] = getattr(module, attr)
        return cls.from_dict(values)

    def _coerce_field(self, name, value):
        default = getattr(self, name)
        if name in BOOL_FIELDS:
            return _coerce_bool(value, default)
        if name in FLOAT_FIELDS:
            return _coerce_float(value, default)
        if name in STR_FIELDS:
            return _coerce_str(value, default)
        if isinstance(default, bool):
            return _coerce_bool(value, default)
        if isinstance(default, float):
            return _coerce_float(value, default)
        if isinstance(default, str):
            return _coerce_str(value, default)
        return _coerce_int(value, default)

    def _apply_values(self, data):
        if data is None:
            return self
        if isinstance(data, Mapping):
            items = data.items()
        elif hasattr(data, "__dict__"):
            items = vars(data).items()
        else:
            return self
        valid = {field.name for field in fields(self)}
        for raw_key, value in items:
            if value is None:
                continue
            key = str(raw_key).strip().lstrip("-").replace("-", "_")
            key = CLI_ALIASES.get(key, key)
            if key not in valid:
                continue
            coerced = self._coerce_field(key, value)
            setattr(self, key, coerced)
        return self

    def apply_overrides(self, overrides=None, **kwargs):
        values = {}
        if overrides is not None:
            if isinstance(overrides, Mapping):
                values.update(overrides)
            elif hasattr(overrides, "__dict__"):
                values.update(vars(overrides))
            else:
                values.update(overrides)
        values.update(kwargs)
        self._apply_values(values)
        return self.clamp()

    def apply_cli_args(self, args):
        return self.apply_overrides(args)

    @_ClassOrInstanceMethod
    def load(self, path=None):
        target = path or self.config_path
        try:
            with open(target, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError, TypeError):
            return self.clamp()
        self._apply_values(data)
        return self.clamp()

    def save(self, path=None):
        target = path or self.config_path
        directory = os.path.dirname(os.path.abspath(target))
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, target)
        return target

    def clamp(self):
        int_positives = (
            "max_connections_per_torrent",
            "max_total_connections",
            "max_peers_per_torrent",
            "max_active_downloads",
            "tracker_reannounce_interval",
            "tracker_min_interval",
            "request_batch",
            "max_inflight",
            "piece_window",
            "peer_idle_drop",
            "connection_timeout",
            "stream_chunk_size",
            "stream_read_timeout",
            "upload_slots",
            "optimistic_unchoke_interval",
        )
        for name in int_positives:
            setattr(self, name, max(1, int(getattr(self, name))))
        for name in (
            "download_rate_limit_kbps",
            "upload_rate_limit_kbps",
            "tracker_max_interval",
            "starved_peer_threshold",
            "numwant_normal",
            "numwant_starved",
            "stream_prebuffer_timeout",
            "seed_time_limit",
        ):
            setattr(self, name, max(0, int(getattr(self, name))))
        if self.tracker_max_interval < self.tracker_min_interval:
            self.tracker_max_interval = self.tracker_min_interval
        if self.max_inflight_endgame < self.max_inflight:
            self.max_inflight_endgame = self.max_inflight
        self.server_port = max(0, min(65535, int(self.server_port)))
        self.ratio_limit = max(0.0, float(self.ratio_limit))
        if not self.download_path:
            self.download_path = "./downloads/"
        if not self.config_path:
            self.config_path = "pytorrent-settings.json"
        if not self.session_path:
            self.session_path = "pytorrent-session.json"
        return self

    def validate(self):
        return self.clamp()
