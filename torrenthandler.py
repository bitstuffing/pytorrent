"""BitTorrent engine coordinator and command-line entry point.

``TorrentHandler`` wires together metadata and storage, piece scheduling,
peer sessions, trackers, and discovery helpers.  The lower layers live in
``piecemanager.py``, ``peerconnection.py``, ``storage.py``,
``trackerclient.py``, and ``handshakehandler.py``.
"""

import argparse
import hashlib
import inspect
import os
import re
import select
import socket
import sys
import threading
import time
from time import monotonic

from rich.console import Console
from rich.table import Table

import config
import metadata as metadata_exchange
from handshakehandler import HandshakeHandler
from magnet import is_magnet, parse_magnet
from peerconnection import PeerConnection
from piecemanager import BLOCK_SIZE, PieceManager
from ratelimiter import RateLimiter
from settings import Settings
from storage import TorrentStorage, decode, parse_info_dict, parse_torrent
from trackerclient import TrackerClient, parse_peers

sys.set_int_max_str_digits(10000)


def _supported_kwargs(target, kwargs):
    """Return only the keyword arguments ``target`` actually accepts."""
    try:
        signature = inspect.signature(target)
    except (TypeError, ValueError):
        return {}
    parameters = signature.parameters
    if any(
        parameter.kind == inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    ):
        return dict(kwargs)
    return {key: value for key, value in kwargs.items() if key in parameters}


def _kbps_to_bytes(value):
    try:
        return max(0.0, float(value)) * 1024.0
    except (TypeError, ValueError):
        return 0.0


def _make_id(name, info_hash):
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(name)).strip("-") or "torrent"
    return f"{slug}-{info_hash.hex()[:8]}"


class _PendingPieceManager:
    """Inert piece manager used while magnet metadata is being fetched."""

    def __init__(self):
        self.total_pieces = 0
        self.piece_length = 0
        self.total_length = 0
        self.pieces_hashes = b""
        self.lock = threading.Condition(threading.Lock())
        self.verified = set()
        self.buffers = {}
        self.requested = {}
        self.cursor_piece = 0
        self.endgame = False

    def is_complete(self):
        return False

    def verified_count(self):
        return 0

    def downloaded_bytes(self):
        return 0

    def has_piece(self, index):
        return False

    def wait_for_piece(self, index, timeout=None):
        return False

    def set_cursor_for_byte(self, byte_offset):
        return 0

    def mark_verified(self, index):
        return None

    def mark_failed(self, index):
        return None

    def clear_peer_requests(self, pieces):
        return None

    def piece_size(self, index):
        return 0

    def block_count(self, index):
        return 0

    def piece_hash(self, index):
        return b""

    def add_block(self, index, begin, block):
        return None

    def next_requests(self, peer_has, limit, peer_inflight):
        return []


class TorrentHandler(HandshakeHandler):
    """Coordinates a single torrent: metadata, peers, storage, and discovery."""

    def __init__(self, torrent_path, console=None, settings=None,
                 download_limiter=None, upload_limiter=None, manager=None):
        self.console = console or Console()
        self.settings = settings if settings is not None else Settings.from_config(config)
        self.settings.clamp()
        handshake_kwargs = _supported_kwargs(
            HandshakeHandler, {"settings": self.settings}
        )
        super().__init__(self.console, **handshake_kwargs)
        self.torrent_path = torrent_path
        self.manager = manager
        self.stats_lock = threading.Lock()
        self.stats = {
            "mse_ok": 0,
            "mse_fail": 0,
            "plain_ok": 0,
            "plain_fail": 0,
        }
        self.error = None
        self.file_index = None
        self.download_only = False

        self._metadata_lock = threading.Lock()
        self._metadata_event = threading.Event()
        self._metadata_apply_lock = threading.Lock()
        self._metadata_ready = False
        self._metadata_applying = False
        self._metadata_bytes = None
        self._metadata_size = None
        self._metadata_pieces = {}
        self._metadata_inflight = {}

        self.is_magnet = is_magnet(torrent_path)
        self.magnet = None
        self._magnet_trackers = []
        if self.is_magnet:
            self.magnet = parse_magnet(torrent_path)
            self.torrent_info = None
            self.info_hash = self.magnet["info_hash"]
            self.name = self.magnet["display_name"]
            self.id = _make_id(self.name, self.info_hash)
            self._magnet_trackers = list(self.magnet["trackers"])
            self.piece_length = 0
            self.total_length = 0
            self.total_pieces = 0
            self.storage = None
            self.download_directory = None
            self.file_lock = None
            self.progress_file = None
            self.pm = _PendingPieceManager()
        else:
            self.torrent_info = self.parse_torrent_file(torrent_path)
            self.info_hash = self.torrent_info["info_hash"]
            self.name = self.torrent_info["name"]
            self.id = _make_id(self.name, self.info_hash)
            self.piece_length = self.torrent_info["piece_length"]
            self.total_length = self.torrent_info["length"]
            self.total_pieces = len(self.torrent_info["pieces"]) // 20
            self.storage = TorrentStorage(
                self.torrent_info, self.settings.download_path
            )
            self.download_directory = self.storage.directory
            self.file_lock = self.storage.lock
            self.progress_file = self.storage.progress_path
            piece_kwargs = _supported_kwargs(
                PieceManager,
                {
                    "settings": self.settings,
                    "piece_window": self.settings.piece_window,
                },
            )
            self.pm = PieceManager(
                self.total_pieces,
                self.piece_length,
                self.total_length,
                self.torrent_info["pieces"],
                **piece_kwargs,
            )
            self._metadata_ready = True
            self._metadata_event.set()
        self.stop_event = threading.Event()
        self.peers = {}
        self.peers_lock = threading.Lock()
        self._verified_since_save = 0
        self._download_thread = None
        self._scheduler_thread = None
        self._generation = 0
        self.http_server = None
        self._started_at = None
        self._paused = False
        self._initial_peers = []
        self._uploaded_bytes = 0
        self._failed_peers = {}
        self.listen_port = config.TORRENT_PORT_RANGE[0]
        self._announce_interval = 1800.0
        self._last_announce = 0.0

        rate_download = _kbps_to_bytes(self.settings.download_rate_limit_kbps)
        rate_upload = _kbps_to_bytes(self.settings.upload_rate_limit_kbps)
        self.download_limiter = (
            download_limiter if download_limiter is not None
            else RateLimiter(rate_download)
        )
        self.upload_limiter = (
            upload_limiter if upload_limiter is not None
            else RateLimiter(rate_upload)
        )
        self.per_torrent_download_limiter = None
        self.per_torrent_upload_limiter = None

        self._rate_lock = threading.Lock()
        self._download_rate = 0
        self._upload_rate = 0
        self._rate_last_time = monotonic()
        self._rate_last_downloaded = 0
        self._rate_last_uploaded = 0

        tracker_kwargs = _supported_kwargs(
            TrackerClient, {"settings": self.settings}
        )
        self._trackers = TrackerClient(
            self.info_hash, self.peer_id, self.listen_port, **tracker_kwargs
        )
        self.dht = None
        self.lsd = None
        self._listen_socket = None
        self._accept_thread = None
        self.load_progress()

    # -- metadata and files ----------------------------------------------
    def parse_torrent_file(self, torrent_path):
        return parse_torrent(torrent_path)

    @staticmethod
    def _decode(value):
        return decode(value)

    @property
    def metadata_pending(self):
        return not self._metadata_ready

    @property
    def metadata_size(self):
        if self._metadata_ready and self._metadata_bytes is not None:
            return len(self._metadata_bytes)
        return self._metadata_size

    def get_metadata_bytes(self):
        return self._metadata_bytes if self._metadata_ready else None

    def wait_for_metadata(self, timeout=None):
        return self._metadata_event.wait(timeout)

    def register_metadata_size(self, size):
        if isinstance(size, bool) or not isinstance(size, int):
            return False
        if size <= 0 or size > metadata_exchange.MAX_METADATA_SIZE:
            return False
        with self._metadata_lock:
            if self._metadata_ready:
                return False
            if self._metadata_size is None:
                self._metadata_size = size
                return True
            return self._metadata_size == size

    def _release_metadata_inflight_locked(self, peer_key, piece):
        owner = self._metadata_inflight.get(piece)
        if owner is None or owner[0] == peer_key:
            self._metadata_inflight.pop(piece, None)

    def metadata_request_pieces(self, peer_key, limit=8, exclude=None):
        excluded = set(exclude or ())
        now = monotonic()
        with self._metadata_lock:
            if self._metadata_ready or self._metadata_applying:
                return []
            for piece, (owner, timestamp) in list(self._metadata_inflight.items()):
                if now - timestamp >= metadata_exchange.REQUEST_TIMEOUT:
                    self._metadata_inflight.pop(piece, None)
            if self._metadata_size is None:
                total = 1
            else:
                total = metadata_exchange.metadata_piece_count(self._metadata_size)
            wanted = []
            limit = max(1, int(limit))
            for piece in range(total):
                if len(wanted) >= limit:
                    break
                if piece in self._metadata_pieces:
                    continue
                if piece in excluded or piece in self._metadata_inflight:
                    continue
                self._metadata_inflight[piece] = (peer_key, now)
                wanted.append(piece)
            return wanted

    def metadata_piece_received(self, peer_key, piece, data, total_size=None):
        if isinstance(piece, bool) or not isinstance(piece, int) or piece < 0:
            return False
        if not isinstance(data, (bytes, bytearray)):
            return False
        data = bytes(data)
        finished = None
        mismatch = False
        with self._metadata_lock:
            if self._metadata_ready or self._metadata_applying:
                return True
            if (isinstance(total_size, int) and not isinstance(total_size, bool)
                    and total_size > 0):
                if total_size > metadata_exchange.MAX_METADATA_SIZE:
                    self._release_metadata_inflight_locked(peer_key, piece)
                    return False
                if self._metadata_size is None:
                    self._metadata_size = total_size
                elif self._metadata_size != total_size:
                    self._release_metadata_inflight_locked(peer_key, piece)
                    return False
            if self._metadata_size is None:
                if piece == 0 and 0 < len(data) < metadata_exchange.METADATA_PIECE_SIZE:
                    self._metadata_size = len(data)
                else:
                    self._release_metadata_inflight_locked(peer_key, piece)
                    return False
            start = piece * metadata_exchange.METADATA_PIECE_SIZE
            if start >= self._metadata_size:
                self._release_metadata_inflight_locked(peer_key, piece)
                return False
            expected = min(
                metadata_exchange.METADATA_PIECE_SIZE,
                self._metadata_size - start,
            )
            if len(data) != expected:
                self._release_metadata_inflight_locked(peer_key, piece)
                return False
            self._metadata_pieces[piece] = data
            self._metadata_inflight.pop(piece, None)
            total_pieces = metadata_exchange.metadata_piece_count(
                self._metadata_size
            )
            if (len(self._metadata_pieces) == total_pieces
                    and all(i in self._metadata_pieces for i in range(total_pieces))):
                raw = b"".join(
                    self._metadata_pieces[i] for i in range(total_pieces)
                )
                if (len(raw) != self._metadata_size
                        or hashlib.sha1(raw).digest() != self.info_hash):
                    self._metadata_pieces.clear()
                    self._metadata_inflight.clear()
                    mismatch = True
                else:
                    self._metadata_applying = True
                    finished = raw
        if mismatch:
            self.console.log("[yellow]Metadata hash mismatch; retrying[/]")
            return False
        if finished is not None:
            self._finalize_metadata(finished)
        return True

    def metadata_piece_rejected(self, peer_key, piece):
        if isinstance(piece, bool) or not isinstance(piece, int):
            return
        with self._metadata_lock:
            owner = self._metadata_inflight.get(piece)
            if owner is not None and owner[0] == peer_key:
                self._metadata_inflight.pop(piece, None)

    def metadata_peer_closed(self, peer_key):
        with self._metadata_lock:
            for piece, (owner, _timestamp) in list(
                self._metadata_inflight.items()
            ):
                if owner == peer_key:
                    self._metadata_inflight.pop(piece, None)

    def _finalize_metadata(self, raw):
        try:
            self.apply_metadata(raw)
        except Exception as exc:
            with self._metadata_lock:
                self._metadata_applying = False
                self._metadata_pieces.clear()
                self._metadata_inflight.clear()
            self.console.log(f"[yellow]Metadata rejected: {exc}[/]")

    def apply_metadata(self, metadata_bytes, trackers=None):
        raw = bytes(metadata_bytes)
        if hashlib.sha1(raw).digest() != self.info_hash:
            raise ValueError("metadata hash does not match the info hash")
        with self._metadata_apply_lock:
            if self._metadata_ready:
                return self.torrent_info
            info = metadata_exchange.decode_metadata(raw)
            if not isinstance(info, dict):
                raise ValueError("metadata is not a torrent info dictionary")
            tracker_list = list(
                self._magnet_trackers if trackers is None else trackers
            )
            torrent_info = parse_info_dict(
                info, trackers=tracker_list, info_hash=self.info_hash
            )
            storage = TorrentStorage(torrent_info, self.settings.download_path)
            piece_kwargs = _supported_kwargs(
                PieceManager,
                {
                    "settings": self.settings,
                    "piece_window": self.settings.piece_window,
                },
            )
            pm = PieceManager(
                len(torrent_info["pieces"]) // 20,
                torrent_info["piece_length"],
                torrent_info["length"],
                torrent_info["pieces"],
                **piece_kwargs,
            )
            with self._metadata_lock:
                self.torrent_info = torrent_info
                self.name = torrent_info["name"]
                self.piece_length = torrent_info["piece_length"]
                self.total_length = torrent_info["length"]
                self.total_pieces = len(torrent_info["pieces"]) // 20
                self.storage = storage
                self.download_directory = storage.directory
                self.file_lock = storage.lock
                self.progress_file = storage.progress_path
                self.pm = pm
                self._metadata_bytes = raw
                self._metadata_size = len(raw)
                self._metadata_ready = True
                self._metadata_applying = False
                self._metadata_pieces.clear()
                self._metadata_inflight.clear()
            self._metadata_event.set()
            self.load_progress()
            self.console.log(f"[green]Metadata received for {self.name}[/]")
            with self.peers_lock:
                peers = list(self.peers.values())
            for peer in peers:
                try:
                    peer._send_bitfield()
                    peer.request_more()
                except Exception:
                    pass
            return self.torrent_info

    def _prepare_files(self):
        if self.storage is None:
            return
        self.storage.prepare_files()

    def load_progress(self):
        if self.storage is None:
            return
        pieces = self.storage.load_progress(self.total_pieces)
        if pieces is None:
            return
        with self.pm.lock:
            self.pm.verified = pieces
        if pieces:
            self.console.print(
                f"[green]Resumed progress: {len(pieces)}/{self.total_pieces} pieces[/]"
            )

    def save_progress(self):
        if self.storage is None:
            return
        with self.pm.lock:
            pieces = sorted(self.pm.verified)
        self.storage.save_progress(pieces)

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
            self.console.print("[green]Download complete.[/]")

    # -- disk I/O --------------------------------------------------------
    def write_piece(self, index, data):
        self.storage.write_piece(index, self.piece_length, data)

    def read_global_range(self, start, end, timeout=60):
        if self.metadata_pending:
            raise ValueError("torrent metadata is not available yet")
        if start < 0 or end > self.total_length or start > end:
            raise ValueError("range outside the torrent")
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
        return self.storage.read_global_range(start, end)

    def read_file_range(self, file_index, start, length, timeout=60):
        if self.torrent_info is None:
            raise ValueError("torrent metadata is not available yet")
        file = self.torrent_info["files"][file_index]
        if start < 0 or start > file["length"]:
            raise ValueError("range outside the file")
        end = min(file["length"], start + length)
        return self.read_global_range(
            file["offset"] + start, file["offset"] + end, timeout
        )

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

    # -- trackers --------------------------------------------------------
    def _torrent_trackers(self):
        if self.torrent_info is None:
            return list(self._magnet_trackers)
        return self.torrent_info["trackers"]

    def tracker_list(self):
        return self._trackers.tracker_list(self._torrent_trackers())

    def _announce_udp(self, tracker_url, params, numwant):
        peers = self._trackers._announce_udp(tracker_url, params, numwant)
        self._announce_interval = self._trackers.interval
        return peers

    @staticmethod
    def _parse_peers(field):
        return parse_peers(field)

    def announce(self, event="started"):
        self._last_announce = monotonic()
        downloaded = self.pm.downloaded_bytes()
        if self.metadata_pending:
            left = 1
        else:
            left = max(0, self.total_length - downloaded)
        with self.peers_lock:
            alive = sum(1 for p in self.peers.values() if p.alive)
        threshold = max(0, int(self.settings.starved_peer_threshold))
        low_peers = alive < threshold
        numwant = int(
            self.settings.numwant_starved if low_peers
            else self.settings.numwant_normal
        )
        if low_peers:
            self.console.log(
                f"[cyan]Tracker announce: only {alive} active peers, "
                f"requesting {numwant}[/]"
            )
        self._trackers.listen_port = self.listen_port
        announce_kwargs = {
            "downloaded": downloaded,
            "left": left,
            "uploaded": self._uploaded_bytes,
            "numwant": numwant,
        }
        if event:
            announce_kwargs["event"] = event
        try:
            peers = self._trackers.announce(
                self._torrent_trackers(), **announce_kwargs
            )
        finally:
            self._announce_interval = self._trackers.interval
        return peers

    # -- peers -----------------------------------------------------------
    def _register_peer(self, peer):
        with self.peers_lock:
            self.peers[peer.key] = peer

    def _unregister_peer(self, peer):
        with self.peers_lock:
            if self.peers.get(peer.key) is peer:
                self.peers.pop(peer.key, None)
            # Back off failed or short-lived peers.
            if getattr(peer, "last_recv", 0) <= getattr(peer, "_connected_at", 0):
                self._failed_peers[peer.key] = monotonic() + 60
            else:
                self._failed_peers[peer.key] = monotonic() + 30

    def _create_peer(self, ip, port, sock=None):
        kwargs = {
            "settings": self.settings,
            "download_limiter": self.download_limiter,
            "upload_limiter": self.upload_limiter,
        }
        if sock is not None:
            kwargs["sock"] = sock
        kwargs = _supported_kwargs(PeerConnection, kwargs)
        return PeerConnection(self, ip, port, **kwargs)

    def _manager_peer_total(self):
        if self.manager is None:
            return 0
        try:
            return sum(len(handler.peers) for handler in self.manager.handlers.values())
        except Exception:
            return 0

    def start_peers(self, peers):
        started = 0
        now = monotonic()
        limit = max(1, int(self.settings.max_connections_per_torrent))
        total_limit = max(1, int(self.settings.max_total_connections))
        with self.peers_lock:
            for ip, port in peers:
                key = (ip, port)
                if key in self.peers:
                    continue
                until = self._failed_peers.get(key, 0)
                if until > now:
                    continue
                if len(self.peers) >= limit:
                    break
                if self.manager is not None and self._manager_peer_total() >= total_limit:
                    break
                pc = self._create_peer(ip, port)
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
            self._trackers.listen_port = port
            self._listen_socket = s
            break
        if self._listen_socket is None:
            self.console.log("[yellow]No free TCP port available for incoming peers[/]")
            return
        generation = self._generation
        self._accept_thread = threading.Thread(
            target=self._accept_loop, args=(generation,), daemon=True
        )
        self._accept_thread.start()
        self.console.log(
            f"[cyan]Listening for incoming connections on TCP {self.listen_port}[/]"
        )

    def _accept_loop(self, generation=None):
        while (
            not self.stop_event.is_set()
            and (generation is None or generation == self._generation)
        ):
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
            peer = self._create_peer(addr[0], addr[1], sock=conn)
            peer.start()

    # -- lifecycle -------------------------------------------------------
    def start(self, peers=None):
        if self._started_at is not None and not self.stop_event.is_set():
            return self
        self._paused = False
        self._generation += 1
        generation = self._generation
        self.stop_event.clear()
        self._started_at = monotonic()
        if peers:
            self._initial_peers = list(peers)
        self._download_thread = threading.Thread(
            target=self._download_loop, args=(generation,), daemon=True
        )
        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop, args=(generation,), daemon=True
        )
        self._start_listener()
        if self.settings.enable_dht:
            try:
                from dht import DhtNode
                dht_kwargs = _supported_kwargs(
                    DhtNode, {"settings": self.settings}
                )
                self.dht = DhtNode(
                    self.info_hash, self.listen_port, self._on_discovered,
                    self.console, **dht_kwargs,
                ).start()
            except Exception as e:
                self.console.log(f"[yellow]DHT unavailable: {e}[/]")
        if self.settings.enable_lsd:
            try:
                from lsd import LocalPeerDiscovery
                lsd_kwargs = _supported_kwargs(
                    LocalPeerDiscovery, {"settings": self.settings}
                )
                self.lsd = LocalPeerDiscovery(
                    self.info_hash, self.listen_port, self._on_discovered,
                    self.console, **lsd_kwargs,
                ).start()
            except Exception as e:
                self.console.log(f"[yellow]LSD unavailable: {e}[/]")
        self._download_thread.start()
        self._scheduler_thread.start()
        return self

    def pause(self):
        self._paused = True
        if self._started_at is not None and not self.stop_event.is_set():
            self.stop()
        return self

    def resume(self):
        self._paused = False
        return self.start()

    def _download_loop(self, generation=None):
        if self._initial_peers:
            self.start_peers(self._initial_peers)
        first = True
        while (
            not self.stop_event.is_set()
            and (generation is None or generation == self._generation)
            and not self.pm.is_complete()
        ):
            try:
                peers = self.announce(event="started" if first else None)
            except Exception as e:
                self.console.log(f"[yellow]announce: {e}[/]")
                peers = []
            first = False
            if peers:
                self.start_peers(peers)
            # Respect the tracker interval, but retry sooner when peer-starved.
            with self.peers_lock:
                alive = sum(1 for p in self.peers.values() if p.alive)
            threshold = max(0, int(self.settings.starved_peer_threshold))
            if alive < threshold:
                wait = min(
                    self._announce_interval,
                    max(1.0, float(self.settings.tracker_reannounce_interval)),
                )
            else:
                wait = self._announce_interval
            waited = 0
            while waited < wait:
                if (
                    self.stop_event.is_set()
                    or (generation is not None and generation != self._generation)
                    or self.pm.is_complete()
                ):
                    return
                time.sleep(1)
                waited += 1
        self.save_progress()

    def _announce_nudge(self):
        if self.stop_event.is_set() or self.pm.is_complete():
            return
        try:
            new_peers = self.announce(event=None)
            if new_peers:
                self.start_peers(new_peers)
        except Exception as e:
            self.console.log(f"[yellow]announce: {e}[/]")

    def _scheduler_loop(self, generation=None):
        last_keepalive = monotonic()
        last_status = 0.0
        while (
            not self.stop_event.is_set()
            and (generation is None or generation == self._generation)
        ):
            with self.peers_lock:
                peers = list(self.peers.values())
            now = monotonic()
            alive_peers = [p for p in peers if p.alive]
            threshold = max(0, int(self.settings.starved_peer_threshold))
            reannounce = max(
                1.0, float(self.settings.tracker_reannounce_interval)
            )
            idle_drop = max(1.0, float(self.settings.peer_idle_drop))

            # Re-announce sooner when starved for peers so the swarm can recover.
            if (
                len(alive_peers) < threshold
                and (now - self._last_announce) >= reannounce
            ):
                threading.Thread(
                    target=self._announce_nudge,
                    daemon=True,
                    name="pytorrent-announce-nudge",
                ).start()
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
                # Drop peers that connect but never deliver data; keep them
                # while the swarm is tiny so rare unchokes can still help.
                if (len(alive_peers) > 5
                        and now - peer._connected_at > idle_drop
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
        current = threading.current_thread()
        for name in ("_download_thread", "_scheduler_thread", "_accept_thread"):
            thread = getattr(self, name)
            if (
                thread is not None
                and thread is not current
                and thread.is_alive()
            ):
                thread.join(timeout=1.0)
            setattr(self, name, None)

    # -- reporting -------------------------------------------------------
    def state_name(self):
        if getattr(self, "error", None):
            return "Error"
        if getattr(self, "_paused", False):
            return "Paused"
        if self.pm.is_complete():
            return "Seeding"
        if self._started_at is None:
            if self.metadata_pending:
                return "Fetching metadata"
            return "Queued"
        if self.stop_event.is_set():
            return "Paused"
        if self.metadata_pending:
            return "Fetching metadata"
        return "Downloading"

    def _sample_rates(self):
        with self._rate_lock:
            now = monotonic()
            downloaded = self.pm.downloaded_bytes()
            uploaded = int(getattr(self, "_uploaded_bytes", 0) or 0)
            elapsed = now - self._rate_last_time
            if elapsed >= 0.25:
                delta_download = max(0, downloaded - self._rate_last_downloaded)
                delta_upload = max(0, uploaded - self._rate_last_uploaded)
                instant_download = delta_download / elapsed
                instant_upload = delta_upload / elapsed
                if self._download_rate:
                    instant_download = (
                        self._download_rate + instant_download
                    ) / 2.0
                if self._upload_rate:
                    instant_upload = (
                        self._upload_rate + instant_upload
                    ) / 2.0
                self._download_rate = int(max(0.0, instant_download))
                self._upload_rate = int(max(0.0, instant_upload))
                self._rate_last_time = now
                self._rate_last_downloaded = downloaded
                self._rate_last_uploaded = uploaded
            return self._download_rate, self._upload_rate

    def _status_entry(self, selected=False):
        downloaded = self.pm.downloaded_bytes()
        total = self.total_length
        complete = self.pm.is_complete()
        if complete:
            progress = 1.0
        elif total > 0:
            progress = min(1.0, max(0.0, downloaded / float(total)))
        else:
            progress = 0.0
        verified = self.pm.verified_count()
        with self.peers_lock:
            peers = sum(
                1 for peer in self.peers.values()
                if getattr(peer, "alive", False)
            )
        with self.stats_lock:
            mse_ok = self.stats.get("mse_ok", 0)
            mse_fail = self.stats.get("mse_fail", 0)
            plain_ok = self.stats.get("plain_ok", 0)
            plain_fail = self.stats.get("plain_fail", 0)
        download_rate, upload_rate = self._sample_rates()
        remaining = max(0, total - downloaded)
        if complete:
            eta = 0.0
        elif download_rate > 0:
            eta = remaining / float(download_rate)
        else:
            eta = None
        return {
            "id": self.id,
            "name": self.name,
            "state": self.state_name(),
            "progress": progress,
            "downloaded": int(downloaded),
            "size": int(total),
            "download_rate": int(download_rate),
            "upload_rate": int(upload_rate),
            "peers": int(peers),
            "eta_seconds": eta,
            "pieces": f"{verified}/{self.pm.total_pieces}",
            "mse": f"{mse_ok}/{mse_fail}",
            "plain": f"{plain_ok}/{plain_fail}",
            "error": self.error,
            "selected": bool(selected),
        }

    def status_snapshot(self):
        entry = self._status_entry(selected=True)
        elapsed = (
            max(0.0, monotonic() - self._started_at)
            if self._started_at is not None else 0.0
        )
        active = 1 if entry["state"] in (
            "Downloading", "Seeding", "Fetching metadata"
        ) else 0
        return {
            "schema": 1,
            "global": {
                "download_rate": entry["download_rate"],
                "upload_rate": entry["upload_rate"],
                "downloaded": entry["downloaded"],
                "uploaded": int(getattr(self, "_uploaded_bytes", 0) or 0),
                "active": active,
                "total": 1,
                "elapsed_seconds": elapsed,
            },
            "downloads": [entry],
            "settings": self.settings.to_dict(),
            "selected_id": self.id,
        }

    def status_table(self):
        snapshot = self.status_snapshot()
        try:
            import ui as ui_module
            render_status = getattr(ui_module, "render_status", None)
            if callable(render_status):
                rendered = render_status(snapshot)
                if rendered is not None:
                    return rendered
        except Exception:
            pass

        downloaded = self.pm.verified_count()
        total = self.pm.total_pieces
        percent = (downloaded * 100.0 / total) if total else 0.0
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
            str(snapshot["downloads"][0]["peers"]),
            snapshot["downloads"][0]["mse"],
            snapshot["downloads"][0]["plain"],
        )
        return table

    def print_download_status(self):
        if getattr(self.console, "_is_dashboard", False):
            self.console.refresh()
        else:
            self.console.print(self.status_table())


# -- command-line entry point -------------------------------------------
def _build_parser():
    parser = argparse.ArgumentParser(
        prog="torrenthandler.py",
        description="Run one or more torrents with the PyTorrent engine.",
    )
    parser.add_argument(
        "torrents", nargs="+",
        help="one or more .torrent files or magnet URIs",
    )
    parser.add_argument("--settings", dest="settings_path", metavar="PATH",
                        help="settings JSON file to load")
    parser.add_argument("--download-rate", dest="download_rate", type=float,
                        metavar="KBPS", help="download limit in KiB/s (0 = unlimited)")
    parser.add_argument("--upload-rate", dest="upload_rate", type=float,
                        metavar="KBPS", help="upload limit in KiB/s (0 = unlimited)")
    parser.add_argument("--max-connections", dest="max_connections", type=int,
                        metavar="N", help="maximum connections per torrent")
    parser.add_argument("--starved-interval", dest="starved_interval", type=float,
                        metavar="SECONDS", help="announce interval when peer-starved")
    parser.add_argument("--numwant", dest="numwant", type=int, metavar="N",
                        help="peers requested from trackers normally")
    parser.add_argument("--starved-numwant", dest="starved_numwant", type=int,
                        metavar="N", help="peers requested when peer-starved")
    parser.add_argument("--save-settings", action="store_true",
                        help="save the effective settings before starting")
    parser.add_argument("--download", action="store_true",
                        help="download only, without starting the HTTP stream server")
    parser.add_argument("--port", type=int, metavar="N",
                        help="HTTP streaming port")
    parser.add_argument("--file", type=int, metavar="INDEX",
                        help="file index to stream")
    return parser


def _load_settings(args):
    if args.settings_path:
        settings = Settings.load(args.settings_path)
        settings.config_path = args.settings_path
        return settings
    settings = Settings()
    if os.path.exists(settings.config_path):
        settings = Settings.load(settings.config_path)
    return settings


def _apply_cli_settings(settings, args):
    overrides = {}
    if args.download_rate is not None:
        overrides["download_rate_limit_kbps"] = args.download_rate
    if args.upload_rate is not None:
        overrides["upload_rate_limit_kbps"] = args.upload_rate
    if args.max_connections is not None:
        overrides["max_connections_per_torrent"] = args.max_connections
    if args.starved_interval is not None:
        overrides["tracker_reannounce_interval"] = args.starved_interval
    if args.numwant is not None:
        overrides["numwant_normal"] = args.numwant
    if args.starved_numwant is not None:
        overrides["numwant_starved"] = args.starved_numwant
    if args.port is not None:
        overrides["server_port"] = args.port
    return settings.apply_overrides(overrides)


def _read_value_from_stdin(label, current):
    if not sys.stdin.isatty():
        return None
    descriptor = None
    original = None
    try:
        import termios
        descriptor = sys.stdin.fileno()
        original = termios.tcgetattr(descriptor)
        mode = list(original)
        mode[3] &= ~termios.ECHO
        termios.tcsetattr(descriptor, termios.TCSADRAIN, mode)
    except (ImportError, OSError, ValueError):
        original = None

    characters = []
    try:
        sys.stdout.write(f"\n{label} [{current}]: ")
        sys.stdout.flush()
        while True:
            character = sys.stdin.read(1)
            if not character:
                break
            if character in ("\r", "\n"):
                break
            if character in ("\x7f", "\b"):
                if characters:
                    characters.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            if character == "\x03":
                raise KeyboardInterrupt
            characters.append(character)
            sys.stdout.write(character)
            sys.stdout.flush()
        sys.stdout.write("\n")
        sys.stdout.flush()
    except (OSError, KeyboardInterrupt):
        return None
    finally:
        if original is not None:
            try:
                termios.tcsetattr(descriptor, termios.TCSADRAIN, original)
            except Exception:
                pass

    text = "".join(characters).strip()
    if not text:
        return None
    try:
        return float(text) if "." in text else int(text)
    except ValueError:
        return text


def _start_key_reader(ui):
    if not sys.stdin.isatty() or not hasattr(ui, "handle_key"):
        return None
    try:
        import termios
        import tty
    except ImportError:
        return None
    try:
        descriptor = sys.stdin.fileno()
        original = termios.tcgetattr(descriptor)
    except (OSError, ValueError):
        return None

    stopped = threading.Event()

    def run():
        try:
            tty.setcbreak(descriptor)
            while not stopped.is_set():
                try:
                    ready, _, _ = select.select([descriptor], [], [], 0.2)
                except (OSError, ValueError):
                    break
                if not ready:
                    continue
                try:
                    chunk = os.read(descriptor, 1)
                except OSError:
                    break
                if not chunk:
                    break
                if chunk == b"\x1b":
                    sequence = chunk
                    for _ in range(2):
                        try:
                            more, _, _ = select.select([descriptor], [], [], 0.02)
                        except (OSError, ValueError):
                            more = []
                        if not more:
                            break
                        sequence += os.read(descriptor, 1)
                    text = sequence.decode("utf-8", "ignore")
                else:
                    text = chunk.decode("utf-8", "ignore")
                if text:
                    try:
                        ui.handle_key(text)
                    except Exception:
                        pass
        finally:
            try:
                termios.tcsetattr(descriptor, termios.TCSADRAIN, original)
            except Exception:
                pass

    thread = threading.Thread(
        target=run, daemon=True, name="pytorrent-keys"
    )
    thread.start()
    return stopped


def _make_command_handler(manager, value_prompt=None):
    def handle(command, payload=None):
        command = str(command or "").strip().lower()
        value = payload
        if isinstance(payload, dict):
            value = payload.get(
                "value", payload.get("kbps", payload.get("seconds"))
            )
        if command == "quit":
            manager.stop()
            return True
        if command == "select_next":
            return manager.select_next() is not None
        if command == "select_prev":
            return manager.select_prev() is not None
        if command in ("pause", "resume", "remove"):
            torrent_id = payload if isinstance(payload, str) else None
            if torrent_id is None:
                torrent_id = manager.selected_id
            if command == "pause":
                return manager.pause(torrent_id)
            if command == "resume":
                return manager.resume(torrent_id)
            return manager.remove(torrent_id)
        settings = {
            "set_download_rate": (
                "download_rate_limit_kbps", "Download rate (KiB/s)",
                manager.settings.download_rate_limit_kbps,
            ),
            "set_upload_rate": (
                "upload_rate_limit_kbps", "Upload rate (KiB/s)",
                manager.settings.upload_rate_limit_kbps,
            ),
            "set_max_connections": (
                "max_connections_per_torrent", "Max connections",
                manager.settings.max_connections_per_torrent,
            ),
            "set_starved_interval": (
                "tracker_reannounce_interval", "Starved interval (s)",
                manager.settings.tracker_reannounce_interval,
            ),
        }
        if command in settings:
            name, label, current = settings[command]
            if value is None and value_prompt is not None:
                value = value_prompt(label, current)
            if value is None:
                return False
            return manager.set_setting(name, value)
        return command in ("toggle_details", "toggle_settings")
    return handle


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        print(
            "Usage: python torrenthandler.py <file.torrent|magnet:?xt=...> "
            "[more sources ...] [--settings PATH] [--download-rate KBPS] "
            "[--upload-rate KBPS] [--download] [--port N] [--file N]"
        )
        return 1

    parser = _build_parser()
    if hasattr(parser, "parse_intermixed_args"):
        args = parser.parse_intermixed_args(argv)
    else:
        args = parser.parse_args(argv)

    settings = _apply_cli_settings(_load_settings(args), args)
    if args.save_settings:
        try:
            settings.save()
        except OSError as exc:
            print(f"Could not save settings: {exc}")
            return 1

    from manager import TorrentManager
    from ui import Dashboard

    ui = Dashboard()
    manager = TorrentManager(settings=settings, console=ui)
    for torrent in args.torrents:
        manager.add(
            torrent,
            file_index=args.file,
            download_only=bool(args.download),
        )
    ui.set_status_provider(manager.status_snapshot)
    interactive = sys.stdin.isatty()
    value_prompt = _read_value_from_stdin if interactive else None
    if hasattr(ui, "set_command_handler"):
        ui.set_command_handler(
            _make_command_handler(manager, value_prompt=value_prompt)
        )

    server = None
    key_stop = None
    ui.start()
    if interactive:
        key_stop = _start_key_reader(ui)
    try:
        manager.start()
        if args.download:
            manager.wait()
            return 0

        from streaming import TorrentStreamServer

        primary = manager.get_handler(manager.selected_id)
        if primary is None:
            handlers = list(manager.handlers.values())
            primary = handlers[0] if handlers else None
        if primary is not None:
            port = args.port if args.port is not None else settings.server_port
            server = TorrentStreamServer(
                primary, port=port, file_index=args.file
            ).start()
            ui.log(f"[green]HTTP: {server.url()}[/]")
        while not manager.stop_event.is_set():
            time.sleep(0.25)
    except KeyboardInterrupt:
        ui.log("[yellow]Stopping...[/]")
    finally:
        if key_stop is not None:
            key_stop.set()
        if server is not None:
            server.stop()
        manager.stop()
        ui.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
