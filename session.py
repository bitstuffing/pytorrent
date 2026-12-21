"""JSON session persistence for the PyTorrent engine.

A session file records which torrents were open (a local ``.torrent`` path or
a magnet URI), whether each one was paused, whether sequential piece
selection was enabled, and which file index was selected.  The module only
uses the standard library so both the manager and the command-line entry
point can share it.

The on-disk format is a small JSON object::

    {
      "schema": 1,
      "settings_path": "pytorrent-settings.json",
      "torrents": [
        {
          "source": "./downloads/example.torrent",
          "paused": false,
          "sequential": true,
          "file_index": 2,
          "download_only": false
        }
      ]
    }

Loading is tolerant: unknown fields are ignored, a plain list of sources is
accepted, and unusable entries are dropped instead of failing the whole
session.
"""

import json
import os

SESSION_SCHEMA = 1
DEFAULT_SESSION_PATH = "pytorrent-session.json"

# Accepted aliases for the torrent source field, in lookup order.
_SOURCE_KEYS = ("source", "path", "torrent", "uri", "magnet", "url")


def _as_bool(value, default=False):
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
    return default


def _as_int(value, default=None):
    if isinstance(value, bool):
        return default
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


def normalize_entry(raw):
    """Return a normalized torrent entry, or ``None`` when unusable."""
    if isinstance(raw, str):
        raw = {"source": raw}
    if not isinstance(raw, dict):
        return None
    source = None
    for key in _SOURCE_KEYS:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            source = value.strip()
            break
    if not source:
        return None
    file_index = _as_int(raw.get("file_index"), None)
    if file_index is not None and file_index < 0:
        file_index = None
    return {
        "source": source,
        "paused": _as_bool(raw.get("paused"), False),
        "sequential": _as_bool(raw.get("sequential"), False),
        "file_index": file_index,
        "download_only": _as_bool(raw.get("download_only"), False),
    }


def normalize_session(data):
    """Normalize decoded session data into a schema-1 dictionary."""
    if isinstance(data, dict):
        torrents = data.get("torrents")
        if torrents is None:
            torrents = data.get("downloads")
        settings_path = data.get("settings_path", data.get("settings"))
    elif isinstance(data, list):
        torrents, settings_path = data, None
    else:
        torrents, settings_path = [], None

    entries = []
    if isinstance(torrents, list):
        for raw in torrents:
            entry = normalize_entry(raw)
            if entry is not None:
                entries.append(entry)

    if not isinstance(settings_path, str) or not settings_path.strip():
        settings_path = None
    else:
        settings_path = settings_path.strip()

    return {
        "schema": SESSION_SCHEMA,
        "torrents": entries,
        "settings_path": settings_path,
    }


def build_session(torrents, settings_path=None):
    """Build a normalized session dictionary from manager-style records."""
    entries = []
    for raw in torrents or ():
        entry = normalize_entry(raw)
        if entry is not None:
            entries.append(entry)
    if isinstance(settings_path, str):
        settings_path = settings_path.strip() or None
    else:
        settings_path = None
    return {
        "schema": SESSION_SCHEMA,
        "torrents": entries,
        "settings_path": settings_path,
    }


def load_session(path=None):
    """Load a session file.

    Raises ``OSError`` when the file cannot be read and ``ValueError`` when
    the JSON payload is malformed.
    """
    target = path or DEFAULT_SESSION_PATH
    with open(target, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return normalize_session(data)


def save_session(path, torrents, settings_path=None):
    """Atomically write a session file and return its path."""
    target = path or DEFAULT_SESSION_PATH
    data = build_session(torrents, settings_path=settings_path)
    directory = os.path.dirname(os.path.abspath(target))
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = target + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, target)
    return target
