"""Pure-Python BitTorrent engine.

This module contains the core download/seed engine used by the CLI and by
embedding applications:
- PieceManager: piece/block state and seek-aware request selection.
- PeerConnection: one peer wire-protocol session.
- TorrentHandler: torrent coordinator (trackers, discovery, peers, storage).
"""

import hashlib
import json
import os
import random
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

import bencodepy
import requests
from rich.console import Console
from rich.table import Table

import config
from handshakehandler import HandshakeHandler

sys.set_int_max_str_digits(10000)

BLOCK_SIZE = 2 ** 14  # 16 KiB


def monotonic():
    return time.monotonic()


class PieceManager:
    """Tracks pieces/blocks and decides what to request next.

    The picker is seek-aware.  ``cursor_piece`` is moved when the HTTP layer
    receives a Range request, so blocks around the seek point are requested
    before the rest of the torrent.
    """

    def __init__(self, total_pieces, piece_length, total_length, pieces_hashes):
        self.total_pieces = total_pieces
        self.piece_length = piece_length
        self.total_length = total_length
        self.pieces_hashes = pieces_hashes

        self.lock = threading.Condition(threading.Lock())
        self.verified = set()
        self.buffers = {}       # piece -> {offset: bytes}
        self.requested = {}     # (piece, offset) -> monotonic ts
        self.cursor_piece = 0
        self.endgame = False
        self._window = None
        self._window_cursor = -1

    def is_complete(self):
        with self.lock:
            return len(self.verified) == self.total_pieces

    def verified_count(self):
        with self.lock:
            return len(self.verified)

    def downloaded_bytes(self):
        with self.lock:
            return sum(self.piece_size(i) for i in self.verified)

    def has_piece(self, index):
        with self.lock:
            return index in self.verified

    def wait_for_piece(self, index, timeout=None):
        deadline = None if timeout is None else monotonic() + timeout
        with self.lock:
            while index not in self.verified:
                if deadline is None:
                    self.lock.wait(timeout=1.0)
                else:
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        return False
                    self.lock.wait(timeout=min(1.0, remaining))
            return True

    def set_cursor_for_byte(self, byte_offset):
        piece = max(0, min(self.total_pieces - 1, byte_offset // self.piece_length))
        with self.lock:
            if piece != self.cursor_piece:
                self.cursor_piece = piece
                self._window = None
                # drop stale requests far from the new play position
                far = config.REQUEST_BATCH * 8
                for key in [k for k in self.requested if abs(k[0] - piece) > far]:
                    self.requested.pop(key, None)
                self.lock.notify_all()
        return piece

    def mark_verified(self, index):
        with self.lock:
            self.verified.add(index)
            self.buffers.pop(index, None)
            for key in [k for k in self.requested if k[0] == index]:
                self.requested.pop(key, None)
            self.lock.notify_all()

    def mark_failed(self, index):
        with self.lock:
            self.buffers.pop(index, None)
            for key in [k for k in self.requested if k[0] == index]:
                self.requested.pop(key, None)
            self.lock.notify_all()

    def clear_peer_requests(self, pieces):
        with self.lock:
            for key in [k for k in self.requested if k[0] in pieces]:
                self.requested.pop(key, None)

    def piece_size(self, index):
        if index == self.total_pieces - 1:
            last = self.total_length % self.piece_length
            return last if last else self.piece_length
        return self.piece_length

    def block_count(self, index):
        return (self.piece_size(index) + BLOCK_SIZE - 1) // BLOCK_SIZE

    def piece_hash(self, index):
        start = index * 20
        return self.pieces_hashes[start:start + 20]

    def add_block(self, index, begin, block):
        """Store a block; return the complete piece when all blocks are present."""
        with self.lock:
            if index in self.verified:
                return None
            buf = self.buffers.setdefault(index, {})
            buf[begin] = block
            self.requested.pop((index, begin), None)

            size = self.piece_size(index)
            expected = set(range(0, size, BLOCK_SIZE))
            if set(buf.keys()) != expected:
                return None

            out = bytearray(size)
            for offset, chunk in buf.items():
                out[offset:offset + len(chunk)] = chunk
            return bytes(out)

    def _ordered_window(self):
        """Piece indices ordered from the cursor, wrapping around once."""
        if self._window is None or self._window_cursor != self.cursor_piece:
            cursor = self.cursor_piece
            self._window = [
                (cursor + delta) % self.total_pieces
                for delta in range(self.total_pieces)
            ]
            self._window_cursor = cursor
        return self._window

    def next_requests(self, peer_has, limit, peer_inflight):
        requests_out = []
        with self.lock:
            if len(self.verified) == self.total_pieces:
                return requests_out

            remaining = self.total_pieces - len(self.verified)
            self.endgame = remaining <= max(8, config.REQUEST_BATCH * 2)
            stale_after = 20.0
            t = monotonic()
            chosen = set()

            def scan(indices):
                for piece in indices:
                    if len(requests_out) >= limit:
                        break
                    if piece in self.verified or piece not in peer_has:
                        continue
                    size = self.piece_size(piece)
                    for begin in range(0, size, BLOCK_SIZE):
                        if len(requests_out) >= limit:
                            break
                        key = (piece, begin)
                        if key in chosen or key in peer_inflight:
                            continue
                        if begin in self.buffers.get(piece, {}):
                            continue
                        ts = self.requested.get(key)
                        if ts is not None and not self.endgame and (t - ts) < stale_after:
                            continue
                        length = min(BLOCK_SIZE, size - begin)
                        requests_out.append((piece, begin, length))
                        chosen.add(key)
                        self.requested[key] = t

            cursor = self.cursor_piece
            hot = 64
            # pass 1: hot window ahead of cursor (streaming priority)
            scan([p for p in range(cursor, min(self.total_pieces, cursor + hot))])
            # pass 2: prefetch ahead
            if len(requests_out) < limit and not self.endgame:
                scan([p for p in range(min(self.total_pieces, cursor + hot), min(self.total_pieces, cursor + hot + 256))])
            # pass 3: fallback/wrap-around
            if len(requests_out) < limit:
                scan(self._ordered_window())
        return requests_out


class PeerConnection:
    """A single peer wire-protocol session (download and basic upload)."""

    def __init__(self, handler, ip, port, sock=None):
        self.handler = handler
        self.ip = ip
        self.port = port
        self.key = (ip, port)
        self.sock = sock
        self.incoming = sock is not None
        self.rc4_in = None
        self.rc4_out = None
        self.decrypted = b""
        self.choked = True
        self.peer_interested = False
        self.am_choking = True
        self.peer_has = set()
        self.inflight = set()
        self.state_lock = threading.RLock()
        self.send_lock = threading.Lock()
        self.alive = False
        self.thread = None
        self.last_send = 0.0
        self.last_recv = monotonic()
        self._connected_at = monotonic()
        self.bytes_received = 0
        self.last_data_at = monotonic()
        self.pex_id = None
        self.pex_last_sent = 0.0
        self.ext_handshake_sent = False
        self.peer_supports_ext = False

    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            if self.incoming:
                ext = self.handler.accept_plain(self.sock, self.handler.info_hash)
                if ext is None:
                    return
                self.peer_supports_ext = ext
                try:
                    self.sock.settimeout(180)
                except OSError:
                    pass
            elif not self._connect():
                return
            self.alive = True
            self.handler._register_peer(self)
            self._send_bitfield()
            self._send_unchoke()
            self._send_interested()
            self._send_ext_handshake()
            self._read_loop()
        except Exception as e:
            self.handler.console.log(f"[yellow]peer {self.ip}:{self.port}: {e}[/]")
        finally:
            self.close()

    def close(self):
        self.alive = False
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.handler._unregister_peer(self)

    def _connect(self):
        result = None
        if config.ENABLE_ENCRYPTED:
            s = self._new_socket()
            if s is None:
                return False
            result = self.handler.encrypted_handshake(s, self.handler.info_hash)
            if result is not None:
                self.sock = s
                self.rc4_in = result.get("rc4_in")
                self.rc4_out = result.get("rc4_out")
                self.decrypted = result.get("leftover", b"")
                peer_handshake = result.get("peer_bt_handshake") or b""
                if len(peer_handshake) >= 26:
                    self.peer_supports_ext = bool(peer_handshake[25] & 0x10)
                self.handler.console.log(
                    f"[green]MSE handshake succeeded with {self.ip}:{self.port}[/]"
                )
                return True
            try:
                s.close()
            except OSError:
                pass

        if not config.ENABLE_PLAIN:
            return False

        s = self._new_socket()
        if s is None:
            return False
        ext = self.handler.plain_handshake(s, self.handler.info_hash, quiet=True)
        if ext is not None:
            self.sock = s
            self.peer_supports_ext = ext
            if ext is not False:
                self.handler.console.log(f"[green]Plain connection with {self.ip}:{self.port}[/]")
            return True
        try:
            s.close()
        except OSError:
            pass
        return False

    def _new_socket(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(15)
            s.connect((self.ip, self.port))
            s.settimeout(max(180, config.MAX_TIMEOUT_PER_CONNECTION * 3))
            return s
        except OSError:
            return None

    @staticmethod
    def _recv_raw(sock, count):
        buf = b""
        while len(buf) < count:
            try:
                chunk = sock.recv(count - len(buf))
            except (socket.timeout, OSError):
                return None
            if not chunk:
                return None
            buf += chunk
        return buf

    def recv_exactly(self, count):
        if self.decrypted:
            if len(self.decrypted) >= count:
                data = self.decrypted[:count]
                self.decrypted = self.decrypted[count:]
                return data
            data = self.decrypted
            self.decrypted = b""
            rest = self._recv_raw(self.sock, count - len(data))
            if rest is None:
                return None
            if self.rc4_in:
                rest = self.rc4_in.crypt(rest)
            return data + rest

        data = self._recv_raw(self.sock, count)
        if data is not None and self.rc4_in:
            data = self.rc4_in.crypt(data)
        return data

    def send(self, message):
        with self.send_lock:
            if self.sock is None:
                return
            if self.rc4_out:
                message = self.rc4_out.crypt(message)
            try:
                self.sock.sendall(message)
                self.last_send = monotonic()
            except OSError:
                self.alive = False

    def _send_interested(self):
        self.send(b"\x00\x00\x00\x01\x02")

    def _send_unchoke(self):
        self.am_choking = False
        self.send(b"\x00\x00\x00\x01\x01")

    def _send_bitfield(self):
        pm = self.handler.pm
        bits = bytearray((pm.total_pieces + 7) // 8)
        has_any = False
        with pm.lock:
            for piece in pm.verified:
                bits[piece // 8] |= 1 << (7 - (piece % 8))
                has_any = True
        if has_any:
            self.send(struct.pack(">IB", 1 + len(bits), 5) + bytes(bits))

    def send_have(self, index):
        self.send(struct.pack(">IBI", 5, 4, index))

    def send_keepalive(self):
        self.send(b"\x00\x00\x00\x00")

    def _send_ext_handshake(self):
        if not config.ENABLE_PEX or self.ext_handshake_sent or not self.peer_supports_ext:
            return
        self.ext_handshake_sent = True
        payload = bencodepy.encode({
            b"m": {b"ut_pex": 1},
            b"v": b"pytorrent/1.0",
            b"p": self.handler.listen_port,
            b"reqq": 250,
        })
        self.send(struct.pack(">IB", 2 + len(payload), 20) + b"\x00" + payload)

    def _send_pex(self):
        if not config.ENABLE_PEX or self.pex_id is None:
            return
        now = monotonic()
        if now - self.pex_last_sent < 60:
            return
        self.pex_last_sent = now
        compact = bytearray()
        with self.handler.peers_lock:
            others = [p for p in self.handler.peers.values()
                      if p is not self and p.alive and p.bytes_received > 0]
        for peer in others[:50]:
            try:
                ip = socket.inet_aton(peer.ip)
                port = peer.port.to_bytes(2, "big")
                compact += ip + port
            except (OSError, ValueError):
                continue
        if not compact:
            return
        payload = bytes([self.pex_id]) + bencodepy.encode({b"added": bytes(compact)})
        self.send(struct.pack(">IB", 2 + len(payload), 20) + b"\x14" + payload)

    def _handle_extended(self, payload):
        if not payload:
            return
        ext_id = payload[0]
        body = payload[1:]
        try:
            msg = bencodepy.decode(body) if body else {}
        except Exception:
            return
        if ext_id == 0:
            m = msg.get(b"m", {}) if isinstance(msg, dict) else {}
            if isinstance(m, dict) and b"ut_pex" in m:
                try:
                    self.pex_id = int(m[b"ut_pex"])
                except (TypeError, ValueError):
                    self.pex_id = None
            return
        if ext_id == 1 and config.ENABLE_PEX and isinstance(msg, dict):
            added = msg.get(b"added")
            if isinstance(added, bytes):
                peers = []
                for i in range(0, len(added) - 5, 6):
                    ip = ".".join(str(b) for b in added[i:i + 4])
                    port = int.from_bytes(added[i + 4:i + 6], "big")
                    if port:
                        peers.append((ip, port))
                if peers:
                    self.handler.start_peers(peers)

    def _read_loop(self):
        while self.alive and not self.handler.stop_event.is_set():
            length_bytes = self.recv_exactly(4)
            if length_bytes is None:
                break
            length = struct.unpack(">I", length_bytes)[0]
            if length == 0:
                continue
            if length > 2 * 1024 * 1024:
                break
            msg_id_bytes = self.recv_exactly(1)
            if msg_id_bytes is None:
                break
            msg_id = msg_id_bytes[0]
            payload = b""
            if length > 1:
                payload = self.recv_exactly(length - 1)
                if payload is None:
                    break
            self._handle_message(msg_id, payload)
            self.request_more()

    def _handle_message(self, msg_id, payload):
        self.last_recv = monotonic()
        if msg_id == 0:      # choke
            self.choked = True
            with self.state_lock:
                self.handler.pm.clear_peer_requests(set(k[0] for k in self.inflight))
                self.inflight.clear()
        elif msg_id == 1:    # unchoke
            self.choked = False
            self.request_more()
        elif msg_id == 2:    # interested
            self.peer_interested = True
            if self.am_choking:
                self._send_unchoke()
        elif msg_id == 3:    # not interested
            self.peer_interested = False
        elif msg_id == 4:    # have
            if len(payload) >= 4:
                with self.state_lock:
                    self.peer_has.add(struct.unpack(">I", payload[:4])[0])
                self.request_more()
        elif msg_id == 5:    # bitfield
            pieces = set()
            for i, byte in enumerate(payload):
                for bit in range(8):
                    if byte & (1 << (7 - bit)):
                        idx = i * 8 + bit
                        if idx < self.handler.pm.total_pieces:
                            pieces.add(idx)
            with self.state_lock:
                self.peer_has.update(pieces)
            self.request_more()
        elif msg_id == 6:    # request
            self._handle_request(payload)
        elif msg_id == 7:    # piece
            self._handle_piece(payload)
        elif msg_id == 8:    # cancel
            if len(payload) >= 12:
                index, begin, _length = struct.unpack(">III", payload[:12])
                with self.state_lock:
                    self.inflight.discard((index, begin))
        elif msg_id == 14:   # have all (fast extension)
            with self.state_lock:
                self.peer_has = set(range(self.handler.pm.total_pieces))
            self.request_more()
        elif msg_id == 20:   # extended (BEP-10)
            self._handle_extended(payload)

    def _handle_piece(self, payload):
        if len(payload) < 8:
            return
        index, begin = struct.unpack(">II", payload[:8])
        block = payload[8:]
        self.bytes_received += len(block)
        self.last_data_at = monotonic()
        with self.state_lock:
            self.inflight.discard((index, begin))
        complete = self.handler.pm.add_block(index, begin, block)
        if complete is None:
            return
        if hashlib.sha1(complete).digest() != self.handler.pm.piece_hash(index):
            self.handler.console.log(
                f"[red]Piece {index} failed hash check; retrying[/]"
            )
            self.handler.pm.mark_failed(index)
            return
        self.handler.write_piece(index, complete)
        self.handler.pm.mark_verified(index)
        self.handler.on_piece_verified(index)

    def _handle_request(self, payload):
        if self.am_choking or len(payload) < 12:
            return
        index, begin, length = struct.unpack(">III", payload[:12])
        if length <= 0 or length > 128 * 1024:
            return
        if not self.handler.pm.has_piece(index):
            return
        block = self.handler.read_block(index, begin, length)
        if block is None:
            return
        msg = struct.pack(">IBII", 9 + len(block), 7, index, begin) + block
        self.send(msg)
        self.handler._uploaded_bytes += len(block)

    def request_more(self):
        pm = self.handler.pm
        with self.state_lock:
            if self.choked or not self.alive or pm.is_complete():
                return
            max_inflight = (
                config.MAX_INFLIGHT_ENDGAME if pm.endgame else config.MAX_INFLIGHT
            )
            want = max(0, max_inflight - len(self.inflight))
            if want == 0:
                return
            requests_out = pm.next_requests(self.peer_has, want, self.inflight)
            for index, begin, length in requests_out:
                self.inflight.add((index, begin))
        for index, begin, length in requests_out:
            self.send(struct.pack(">IBIII", 13, 6, index, begin, length))


class TorrentHandler(HandshakeHandler):
    """Coordinates a single torrent: metadata, peers, storage, and discovery."""

    def __init__(self, torrent_path, console=None):
        self.console = console or Console()
        super().__init__(self.console)
        self.torrent_path = torrent_path
        self.stats_lock = threading.Lock()
        self.stats = {
            "mse_ok": 0,
            "mse_fail": 0,
            "plain_ok": 0,
            "plain_fail": 0,
        }
        self.torrent_info = self.parse_torrent_file(torrent_path)
        self.info_hash = self.torrent_info["info_hash"]
        self.name = self.torrent_info["name"]
        self.piece_length = self.torrent_info["piece_length"]
        self.total_length = self.torrent_info["length"]
        self.total_pieces = len(self.torrent_info["pieces"]) // 20

        self.download_directory = os.path.join(config.DOWNLOAD_PATH, self.name)
        os.makedirs(self.download_directory, exist_ok=True)
        self._prepare_files()

        self.pm = PieceManager(
            self.total_pieces,
            self.piece_length,
            self.total_length,
            self.torrent_info["pieces"],
        )
        self.progress_file = os.path.join(self.download_directory, "download.progress")
        self.file_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.peers = {}
        self.peers_lock = threading.Lock()
        self._verified_since_save = 0
        self._download_thread = None
        self._scheduler_thread = None
        self.http_server = None
        self._started_at = None
        self._initial_peers = []
        self._trackers_cache = []
        self._trackers_ts = 0.0
        self._uploaded_bytes = 0
        self._failed_peers = {}
        self.listen_port = config.TORRENT_PORT_RANGE[0]
        self._announce_interval = 1800.0
        self._last_announce = 0.0
        self.dht = None
        self.lsd = None
        self._listen_socket = None
        self._accept_thread = None
        self.load_progress()

    # Torrent metadata
    def parse_torrent_file(self, torrent_path):
        with open(torrent_path, "rb") as f:
            torrent_data = bencodepy.decode(f.read())

        info = torrent_data[b"info"]
        info_hash = hashlib.sha1(bencodepy.encode(info)).digest()

        name = self._decode(info.get(b"name.utf-8") or info[b"name"])
        pieces = info[b"pieces"]
        piece_length = info[b"piece length"]

        files = []
        offset = 0
        if b"files" in info:
            for file in info[b"files"]:
                path = "/".join(
                    self._decode(part) for part in file[b"path"]
                )
                length = file[b"length"]
                files.append({"path": path, "length": length, "offset": offset})
                offset += length
        else:
            length = info[b"length"]
            files.append({"path": name, "length": length, "offset": 0})
            offset = length

        trackers = []
        if b"announce" in torrent_data:
            trackers.append(self._decode(torrent_data[b"announce"]))
        if b"announce-list" in torrent_data:
            for tier in torrent_data[b"announce-list"]:
                for tracker in tier:
                    trackers.append(self._decode(tracker))

        return {
            "name": name,
            "pieces": pieces,
            "piece_length": piece_length,
            "files": files,
            "info_hash": info_hash,
            "length": offset,
            "trackers": trackers,
        }

    @staticmethod
    def _decode(value):
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return value

    def _prepare_files(self):
        for file in self.torrent_info["files"]:
            rel = file["path"].replace("\\", "/").lstrip("/")
            parts = [p for p in rel.split("/") if p not in ("", ".", "..")]
            full = os.path.join(self.download_directory, *parts)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            length = file["length"]
            file["full_path"] = full
            if not os.path.exists(full) or os.path.getsize(full) != length:
                with open(full, "wb") as f:
                    if length:
                        f.truncate(length)

    # Progress
    def load_progress(self):
        if not os.path.exists(self.progress_file):
            return
        try:
            with open(self.progress_file, "r") as f:
                data = json.load(f)
            pieces = {
                int(i) for i in data.get("downloaded_pieces", [])
                if 0 <= int(i) < self.total_pieces
            }
            with self.pm.lock:
                self.pm.verified = pieces
            if pieces:
                self.console.print(
                    f"[green]Resumed progress: {len(pieces)}/{self.total_pieces} pieces[/]"
                )
        except (OSError, ValueError, TypeError):
            pass

    def save_progress(self):
        with self.pm.lock:
            data = {
                "downloaded_pieces": sorted(self.pm.verified),
                "updated": time.time(),
            }
        tmp = self.progress_file + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.replace(tmp, self.progress_file)
        except OSError:
            pass

    def on_piece_verified(self, index):
        self._verified_since_save += 1
        with self.peers_lock:
            peers = list(self.peers.values())
        for peer in peers:
            try:
                peer.send_have(index)
            except Exception:
                pass
        if self._verified_since_save >= 8 or self.pm.is_complete():
            self._verified_since_save = 0
            self.save_progress()
        if self.pm.is_complete():
            self.console.print("[green]Descarga completa.[/]")

    # Disk I/O
    def write_piece(self, index, data):
        global_start = index * self.piece_length
        global_end = global_start + len(data)
        with self.file_lock:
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

    def read_global_range(self, start, end, timeout=60):
        if start < 0 or end > self.total_length or start > end:
            raise ValueError("rango fuera del fichero")
        if start == end:
            return b""
        first = start // self.piece_length
        last = (end - 1) // self.piece_length
        deadline = monotonic() + timeout
        for piece in range(first, last + 1):
            remaining = deadline - monotonic()
            if remaining <= 0 or not self.pm.wait_for_piece(piece, remaining):
                raise TimeoutError(
                    f"piece {piece} is not available yet (range {start}-{end})"
                )
        out = bytearray()
        with self.file_lock:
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

    def read_file_range(self, file_index, start, length, timeout=60):
        file = self.torrent_info["files"][file_index]
        if start < 0 or start > file["length"]:
            raise ValueError("rango fuera del fichero")
        end = min(file["length"], start + length)
        return self.read_global_range(file["offset"] + start, file["offset"] + end, timeout)

    def read_block(self, index, begin, length):
        if not self.pm.has_piece(index):
            return None
        piece_size = self.pm.piece_size(index)
        if begin < 0 or length <= 0 or begin + length > piece_size:
            return None
        return self.read_global_range(
            index * self.piece_length + begin,
            index * self.piece_length + begin + length,
            timeout=10,
        )

    # Trackers / peers
    def tracker_list(self):
        now = monotonic()
        if self._trackers_cache and now - self._trackers_ts < 600:
            return self._trackers_cache
        trackers = []
        for url in self.torrent_info["trackers"]:
            if url.startswith(("http://", "https://", "udp://")):
                trackers.append(url)
        try:
            r = requests.get(config.TRACKERS_URL, timeout=10)
            if r.ok:
                for line in r.text.splitlines():
                    line = line.strip()
                    if line.startswith(("http://", "https://", "udp://")):
                        trackers.append(line)
        except requests.RequestException:
            pass
        seen = set()
        out = []
        for url in trackers:
            if url not in seen:
                seen.add(url)
                out.append(url)
        self._trackers_cache = out
        self._trackers_ts = now
        return out

    def _announce_udp(self, tracker_url, params, numwant):
        parsed = urlparse(tracker_url)
        host = parsed.hostname
        port = parsed.port or 6969
        if not host:
            return []
        addr = (socket.gethostbyname(host), port)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(4)
        try:
            # Connect
            tx = random.randint(0, 0xFFFFFFFF)
            packet = struct.pack(">QII", 0x41727101980, 0, tx)
            conn_id = None
            for _ in range(2):
                sock.sendto(packet, addr)
                try:
                    data, _ = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                if len(data) < 16:
                    continue
                action, rtx, conn_id = struct.unpack(">IIQ", data[:16])
                if action == 0 and rtx == tx:
                    break
                conn_id = None
            if conn_id is None:
                return []

            # Announce
            tx = random.randint(0, 0xFFFFFFFF)
            event_map = {"completed": 1, "started": 2, "stopped": 3}
            ev = event_map.get(params.get("event"), 0)
            key = random.randint(0, 0xFFFFFFFF)
            body = struct.pack(
                ">QII20s20sQQQIIIiH",
                conn_id,
                1,
                tx,
                params["info_hash"],
                params["peer_id"],
                int(params["downloaded"]),
                int(params["left"]),
                int(params["uploaded"]),
                ev,
                0,
                key,
                int(numwant),
                int(params["port"]),
            )
            for _ in range(2):
                sock.sendto(body, addr)
                try:
                    data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                if len(data) < 20:
                    continue
                action, rtx, interval, leechers, seeders = struct.unpack(">IIIII", data[:20])
                if action != 1 or rtx != tx:
                    continue
                if isinstance(interval, int) and interval > 0:
                    self._announce_interval = max(60, min(int(interval), 1800))
                peers = []
                payload = data[20:]
                for i in range(0, len(payload) - 5, 6):
                    ip = ".".join(str(b) for b in payload[i:i + 4])
                    peer_port = int.from_bytes(payload[i + 4:i + 6], "big")
                    peers.append((ip, peer_port))
                return peers
            return []
        finally:
            sock.close()

    def announce(self, event="started"):
        # Do NOT pre-quote: requests encodes params itself, and quoting twice
        # corrupts the binary info_hash.
        self._last_announce = monotonic()
        downloaded = self.pm.downloaded_bytes()
        left = max(0, self.total_length - downloaded)
        with self.peers_lock:
            alive = sum(1 for p in self.peers.values() if p.alive)
        low_peers = alive < 3
        numwant = 100 if low_peers else 80
        if low_peers:
            self.console.log(f"[cyan]Tracker announce: only {alive} active peers, requesting {numwant}[/]")
        params = {
            "info_hash": self.info_hash,
            "peer_id": self.peer_id,
            "port": str(self.listen_port),
            "uploaded": str(self._uploaded_bytes),
            "downloaded": str(downloaded),
            "left": str(left),
            "compact": "1",
            "numwant": str(numwant),
        }
        if event:
            params["event"] = event
        peers = set()
        for tracker in self.tracker_list()[:16]:
            try:
                if tracker.startswith("udp://"):
                    peers.update(self._announce_udp(tracker, params, numwant))
                else:
                    resp = requests.get(tracker, params=params, timeout=15)
                    if not resp.ok:
                        continue
                    data = bencodepy.decode(resp.content)
                    peers.update(self._parse_peers(data.get(b"peers")))
                    interval = data.get(b"interval")
                    if isinstance(interval, int) and interval > 0:
                        # Respect tracker rate limits but keep retrying reasonably often.
                        self._announce_interval = max(60, min(int(interval), 1800))
                if len(peers) >= 50:
                    break
            except Exception:
                continue
        return list(peers)

    @staticmethod
    def _parse_peers(field):
        peers = []
        if field is None:
            return peers
        if isinstance(field, list):
            for peer in field:
                ip = peer.get(b"ip", b"").decode("utf-8", "replace")
                port = peer.get(b"port", 0)
                if ip and port:
                    peers.append((ip, int(port)))
        elif isinstance(field, bytes):
            for i in range(0, len(field) - 5, 6):
                ip = ".".join(str(b) for b in field[i:i + 4])
                port = int.from_bytes(field[i + 4:i + 6], "big")
                peers.append((ip, port))
        return peers

    def _register_peer(self, peer):
        with self.peers_lock:
            self.peers[peer.key] = peer

    def _unregister_peer(self, peer):
        with self.peers_lock:
            if self.peers.get(peer.key) is peer:
                self.peers.pop(peer.key, None)
            # backoff failed/short-lived peers
            if getattr(peer, "last_recv", 0) <= getattr(peer, "_connected_at", 0):
                self._failed_peers[peer.key] = monotonic() + 60
            else:
                self._failed_peers[peer.key] = monotonic() + 30

    def start_peers(self, peers):
        started = 0
        now = monotonic()
        with self.peers_lock:
            for ip, port in peers:
                key = (ip, port)
                if key in self.peers:
                    continue
                until = self._failed_peers.get(key, 0)
                if until > now:
                    continue
                if len(self.peers) >= config.MAX_WORKERS * 10:
                    break
                pc = PeerConnection(self, ip, port)
                self.peers[key] = pc
                pc.start()
                started += 1
        if started:
            self.console.print(f"[cyan]Connecting to {started} peers[/]")
        return started

    def _on_discovered(self, peers):
        if peers and not self.stop_event.is_set():
            self.start_peers(peers)

    def _start_listener(self):
        if self._listen_socket is not None:
            return
        lo, hi = config.TORRENT_PORT_RANGE
        for port in range(lo, hi + 1):
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", port))
                s.listen(32)
                s.settimeout(1.0)
            except OSError:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
                continue
            self.listen_port = port
            self._listen_socket = s
            break
        if self._listen_socket is None:
            self.console.log("[yellow]No free TCP port available for incoming peers[/]")
            return
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        self.console.log(f"[cyan]Listening for incoming connections on TCP {self.listen_port}[/]")

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self._listen_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(30)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            peer = PeerConnection(self, addr[0], addr[1], sock=conn)
            peer.start()

    # Download lifecycle
    def start(self, peers=None):
        if self._started_at is not None:
            return self
        self.stop_event.clear()
        self._started_at = monotonic()
        if peers:
            self._initial_peers = list(peers)
        self._download_thread = threading.Thread(
            target=self._download_loop, daemon=True
        )
        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, daemon=True
        )
        self._start_listener()
        if config.ENABLE_DHT:
            try:
                from dht import DhtNode
                self.dht = DhtNode(
                    self.info_hash, self.listen_port, self._on_discovered, self.console
                ).start()
            except Exception as e:
                self.console.log(f"[yellow]DHT unavailable: {e}[/]")
        if config.ENABLE_LSD:
            try:
                from lsd import LocalPeerDiscovery
                self.lsd = LocalPeerDiscovery(
                    self.info_hash, self.listen_port, self._on_discovered, self.console
                ).start()
            except Exception as e:
                self.console.log(f"[yellow]LSD unavailable: {e}[/]")
        self._download_thread.start()
        self._scheduler_thread.start()
        return self

    def _download_loop(self):
        if self._initial_peers:
            self.start_peers(self._initial_peers)
        first = True
        while not self.stop_event.is_set() and not self.pm.is_complete():
            try:
                peers = self.announce(event="started" if first else None)
            except Exception as e:
                self.console.log(f"[yellow]announce: {e}[/]")
                peers = []
            first = False
            if peers:
                self.start_peers(peers)
            # Respect the tracker interval, but retry sooner when the swarm is starved.
            with self.peers_lock:
                alive = sum(1 for p in self.peers.values() if p.alive)
            if alive == 0:
                wait = min(self._announce_interval, 30)
            elif alive < 3:
                wait = min(self._announce_interval, 45)
            else:
                wait = self._announce_interval
            waited = 0
            while waited < wait:
                if self.stop_event.is_set() or self.pm.is_complete():
                    return
                time.sleep(1)
                waited += 1
        self.save_progress()

    def _scheduler_loop(self):
        last_keepalive = monotonic()
        last_status = 0.0
        while not self.stop_event.is_set():
            with self.peers_lock:
                peers = list(self.peers.values())
            now = monotonic()
            alive_peers = [p for p in peers if p.alive]

            # Re-announce sooner when starved for peers so the swarm can recover.
            if len(alive_peers) < 3 and (now - self._last_announce) >= 45:
                def _nudge():
                    if self.stop_event.is_set() or self.pm.is_complete():
                        return
                    try:
                        new_peers = self.announce(event=None)
                        if new_peers:
                            self.start_peers(new_peers)
                    except Exception as e:
                        self.console.log(f"[yellow]announce: {e}[/]")
                threading.Thread(target=_nudge, daemon=True, name="pytorrent-announce-nudge").start()
                self._last_announce = now
            for peer in peers:
                if not peer.alive:
                    continue
                try:
                    peer.request_more()
                except Exception:
                    pass
                try:
                    peer._send_pex()
                except Exception:
                    pass
                # Drop peers that connect but never deliver: they waste sockets and
                # announce slots. Keep them while the swarm is tiny so we can still
                # benefit from rare unchokes.
                if (len(alive_peers) > 5
                        and now - peer._connected_at > config.PEER_IDLE_DROP
                        and peer.bytes_received == 0):
                    self.console.log(
                        f"[yellow]dropping idle peer {peer.ip}:{peer.port}[/]"
                    )
                    try:
                        peer.close()
                    except Exception:
                        pass
            if monotonic() - last_keepalive > 30:
                last_keepalive = monotonic()
                for peer in peers:
                    if peer.alive:
                        try:
                            peer.send_keepalive()
                        except Exception:
                            pass
            if now - last_status > 10:
                last_status = now
                if getattr(self.console, "_is_dashboard", False):
                    self.console.refresh()
                else:
                    self.print_download_status()
            if self.pm.is_complete():
                self.save_progress()
                self.console.log("[green]Download complete.[/]")
                return
            if len(self._failed_peers) > 2000:
                with self.peers_lock:
                    self._failed_peers = {
                        k: v for k, v in self._failed_peers.items() if v > now
                    }
            time.sleep(1)

    def wait_for_complete(self, timeout=None):
        deadline = None if timeout is None else monotonic() + timeout
        while not self.pm.is_complete():
            if self.stop_event.is_set():
                return False
            if deadline is not None and monotonic() > deadline:
                return False
            time.sleep(0.5)
        return True

    def stop(self):
        self.stop_event.set()
        with self.peers_lock:
            peers = list(self.peers.values())
        for peer in peers:
            peer.close()
        if self._listen_socket is not None:
            try:
                self._listen_socket.close()
            except OSError:
                pass
            self._listen_socket = None
        if self.dht is not None:
            try:
                self.dht.stop()
            except Exception:
                pass
        if self.lsd is not None:
            try:
                self.lsd.stop()
            except Exception:
                pass
        self.save_progress()
        if self.http_server is not None:
            self.http_server.stop()

    def status_table(self):
        downloaded = self.pm.verified_count()
        total = self.pm.total_pieces
        percent = (downloaded * 100.0 / total) if total else 0.0
        with self.peers_lock:
            peers = sum(1 for peer in self.peers.values() if peer.alive)
        with self.stats_lock:
            mse_ok = self.stats.get("mse_ok", 0)
            mse_fail = self.stats.get("mse_fail", 0)
            plain_ok = self.stats.get("plain_ok", 0)
            plain_fail = self.stats.get("plain_fail", 0)
        table = Table(title=f"Download Status — {self.name}", expand=True)
        table.add_column("Pieces", style="cyan", justify="right")
        table.add_column("Total", style="magenta", justify="right")
        table.add_column("Progress", style="green", justify="right")
        table.add_column("Peers", style="yellow", justify="right")
        table.add_column("MSE ok/fail", style="magenta", justify="right")
        table.add_column("Plain ok/fail", style="green", justify="right")
        table.add_row(
            str(downloaded),
            str(total),
            f"{percent:.2f}%",
            str(peers),
            f"{mse_ok}/{mse_fail}",
            f"{plain_ok}/{plain_fail}",
        )
        return table

    def print_download_status(self):
        if getattr(self.console, "_is_dashboard", False):
            self.console.refresh()
        else:
            self.console.print(self.status_table())


# CLI
def main(argv=None):
    argv = argv or sys.argv[1:]
    if not argv:
        print("Usage: python torrenthandler.py <file.torrent> [--port N] [--file N] [--download]")
        return 1

    torrent = argv[0]
    port = config.SERVER_PORT
    file_index = None
    download_only = False
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--port":
            port = int(argv[i + 1]); i += 2
        elif arg == "--file":
            file_index = int(argv[i + 1]); i += 2
        elif arg == "--download":
            download_only = True; i += 1
        else:
            i += 1

    from ui import Dashboard

    ui = Dashboard()
    handler = TorrentHandler(torrent, console=ui)
    ui.set_status_provider(handler.status_table)
    ui.start()
    try:
        handler.start()
        if download_only:
            handler.wait_for_complete()
            return 0

        from streaming import TorrentStreamServer

        server = TorrentStreamServer(handler, port=port, file_index=file_index).start()
        ui.log(f"[green]HTTP: {server.url()}[/]")
        while not handler.stop_event.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        ui.log("[yellow]Stopping...[/]")
    finally:
        handler.stop()
        ui.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
