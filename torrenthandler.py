"""BitTorrent engine coordinator and command-line entry point.

``TorrentHandler`` wires together metadata and storage, piece scheduling,
peer sessions, trackers, and discovery helpers.  The lower layers live in
``piecemanager.py``, ``peerconnection.py``, ``storage.py``,
``trackerclient.py``, and ``handshakehandler.py``.
"""

import socket
import sys
import threading
import time
from time import monotonic

from rich.console import Console
from rich.table import Table

import config
from handshakehandler import HandshakeHandler
from peerconnection import PeerConnection
from piecemanager import BLOCK_SIZE, PieceManager
from storage import TorrentStorage, decode, parse_torrent
from trackerclient import TrackerClient, parse_peers

sys.set_int_max_str_digits(10000)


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

        self.storage = TorrentStorage(self.torrent_info, config.DOWNLOAD_PATH)
        self.download_directory = self.storage.directory
        self.file_lock = self.storage.lock
        self.progress_file = self.storage.progress_path

        self.pm = PieceManager(
            self.total_pieces,
            self.piece_length,
            self.total_length,
            self.torrent_info["pieces"],
        )
        self.stop_event = threading.Event()
        self.peers = {}
        self.peers_lock = threading.Lock()
        self._verified_since_save = 0
        self._download_thread = None
        self._scheduler_thread = None
        self.http_server = None
        self._started_at = None
        self._initial_peers = []
        self._uploaded_bytes = 0
        self._failed_peers = {}
        self.listen_port = config.TORRENT_PORT_RANGE[0]
        self._announce_interval = 1800.0
        self._last_announce = 0.0
        self._trackers = TrackerClient(
            self.info_hash, self.peer_id, self.listen_port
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

    def _prepare_files(self):
        self.storage.prepare_files()

    def load_progress(self):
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
    def tracker_list(self):
        return self._trackers.tracker_list(self.torrent_info["trackers"])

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
        left = max(0, self.total_length - downloaded)
        with self.peers_lock:
            alive = sum(1 for p in self.peers.values() if p.alive)
        low_peers = alive < 3
        numwant = 100 if low_peers else 80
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
                self.torrent_info["trackers"], **announce_kwargs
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
            self._trackers.listen_port = port
            self._listen_socket = s
            break
        if self._listen_socket is None:
            self.console.log("[yellow]No free TCP port available for incoming peers[/]")
            return
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        self.console.log(
            f"[cyan]Listening for incoming connections on TCP {self.listen_port}[/]"
        )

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

    # -- lifecycle -------------------------------------------------------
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
            # Respect the tracker interval, but retry sooner when peer-starved.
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

    def _announce_nudge(self):
        if self.stop_event.is_set() or self.pm.is_complete():
            return
        try:
            new_peers = self.announce(event=None)
            if new_peers:
                self.start_peers(new_peers)
        except Exception as e:
            self.console.log(f"[yellow]announce: {e}[/]")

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

    # -- reporting -------------------------------------------------------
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


# -- command-line entry point -------------------------------------------
def main(argv=None):
    argv = argv or sys.argv[1:]
    if not argv:
        print(
            "Usage: python torrenthandler.py <file.torrent> "
            "[--port N] [--file N] [--download]"
        )
        return 1

    torrent = argv[0]
    port = config.SERVER_PORT
    file_index = None
    download_only = False
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--port":
            port = int(argv[i + 1])
            i += 2
        elif arg == "--file":
            file_index = int(argv[i + 1])
            i += 2
        elif arg == "--download":
            download_only = True
            i += 1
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

        server = TorrentStreamServer(
            handler, port=port, file_index=file_index
        ).start()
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
