"""Torrent metadata parsing, file storage, and resume progress persistence."""

import hashlib
import json
import os
import threading
import time

import bencodepy


def decode(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def parse_info_dict(info, trackers=None, info_hash=None):
    """Build the engine's metadata dictionary from a decoded ``info`` dict."""
    if not isinstance(info, dict):
        raise ValueError("torrent info must be a dictionary")

    name = decode(info.get(b"name.utf-8") or info.get(b"name") or b"")
    pieces = info.get(b"pieces")
    piece_length = info.get(b"piece length")
    if not isinstance(pieces, bytes) or len(pieces) % 20 != 0:
        raise ValueError("torrent info has invalid piece hashes")
    if not isinstance(piece_length, int) or piece_length <= 0:
        raise ValueError("torrent info has an invalid piece length")
    if info_hash is None:
        info_hash = hashlib.sha1(bencodepy.encode(info)).digest()

    files = []
    offset = 0
    if b"files" in info:
        for entry in info[b"files"]:
            if not isinstance(entry, dict):
                raise ValueError("torrent file entry must be a dictionary")
            path = "/".join(decode(part) for part in entry[b"path"])
            length = entry[b"length"]
            if not isinstance(length, int) or length < 0:
                raise ValueError("torrent file has an invalid length")
            files.append({"path": path, "length": length, "offset": offset})
            offset += length
    else:
        length = info[b"length"]
        if not isinstance(length, int) or length < 0:
            raise ValueError("torrent has an invalid length")
        files.append({"path": name, "length": length, "offset": 0})
        offset = length

    tracker_list = []
    for tracker in trackers or []:
        tracker = decode(tracker)
        if tracker:
            tracker_list.append(tracker)

    return {
        "name": name,
        "pieces": pieces,
        "piece_length": piece_length,
        "files": files,
        "info_hash": info_hash,
        "length": offset,
        "trackers": tracker_list,
    }


def parse_torrent(torrent_path):
    """Parse a .torrent file into the engine's metadata dictionary."""
    with open(torrent_path, "rb") as f:
        torrent_data = bencodepy.decode(f.read())

    info = torrent_data[b"info"]
    info_hash = hashlib.sha1(bencodepy.encode(info)).digest()

    trackers = []
    if b"announce" in torrent_data:
        trackers.append(decode(torrent_data[b"announce"]))
    if b"announce-list" in torrent_data:
        for tier in torrent_data[b"announce-list"]:
            for tracker in tier:
                trackers.append(decode(tracker))

    return parse_info_dict(info, trackers=trackers, info_hash=info_hash)


class TorrentStorage:
    """Maps torrent byte ranges onto files in the download directory."""

    def __init__(self, torrent_info, download_root):
        self.torrent_info = torrent_info
        self.directory = os.path.join(download_root, torrent_info["name"])
        self.progress_path = os.path.join(self.directory, "download.progress")
        self.lock = threading.Lock()
        os.makedirs(self.directory, exist_ok=True)
        self.prepare_files()

    def prepare_files(self):
        """Create sparse placeholder files for every torrent entry."""
        for file in self.torrent_info["files"]:
            rel = file["path"].replace("\\", "/").lstrip("/")
            parts = [p for p in rel.split("/") if p not in ("", ".", "..")]
            full = os.path.join(self.directory, *parts)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            length = file["length"]
            file["full_path"] = full
            if not os.path.exists(full) or os.path.getsize(full) != length:
                with open(full, "wb") as f:
                    if length:
                        f.truncate(length)

    def write_piece(self, index, piece_length, data):
        """Write a verified piece across every file it spans."""
        global_start = index * piece_length
        global_end = global_start + len(data)
        with self.lock:
            for file in self.torrent_info["files"]:
                f_start = file["offset"]
                f_end = f_start + file["length"]
                if global_end <= f_start or global_start >= f_end:
                    continue
                start = max(global_start, f_start)
                end = min(global_end, f_end)
                with open(file["full_path"], "r+b") as f:
                    f.seek(start - f_start)
                    f.write(data[start - global_start:end - global_start])

    def read_global_range(self, start, end):
        """Read verified bytes ``[start, end)`` from the backing files."""
        out = bytearray()
        with self.lock:
            pos = start
            while pos < end:
                for file in self.torrent_info["files"]:
                    f_start = file["offset"]
                    f_end = f_start + file["length"]
                    if pos < f_start or pos >= f_end:
                        continue
                    take = min(end, f_end) - pos
                    with open(file["full_path"], "rb") as f:
                        f.seek(pos - f_start)
                        out += f.read(take)
                    pos += take
                    break
        return bytes(out)

    def load_progress(self, total_pieces):
        """Return saved verified piece indices, or None if no valid save exists."""
        if not os.path.exists(self.progress_path):
            return None
        try:
            with open(self.progress_path, "r") as f:
                data = json.load(f)
            return {
                int(i) for i in data.get("downloaded_pieces", [])
                if 0 <= int(i) < total_pieces
            }
        except (OSError, ValueError, TypeError):
            return None

    def save_progress(self, verified_pieces):
        data = {
            "downloaded_pieces": sorted(verified_pieces),
            "updated": time.time(),
        }
        tmp = self.progress_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.replace(tmp, self.progress_path)
        except OSError:
            pass
