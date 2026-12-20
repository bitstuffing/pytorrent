"""Minimal BEP-5 DHT node used for peer discovery.

The node keeps a flat routing table of recently seen nodes, answers
``ping``/``find_node``/``get_peers``/``announce_peer`` and issues ``get_peers``
lookups for the torrent info hash.  It never serves peer lists for other info
hashes; ``announce_peer`` is acknowledged so other nodes keep us in their
tables.

Every operation is best-effort: socket and bencode failures are swallowed so a
broken DHT can never take down downloading or streaming.
"""

import hashlib
import os
import socket
import threading
import time

import bencodepy

import config


class DhtNode:
    def __init__(self, info_hash, port, on_peers, console=None):
        self.info_hash = info_hash
        self.port = port
        self.on_peers = on_peers
        self.console = console

        self.node_id = os.urandom(20)
        self.sock = None
        self.stop_event = threading.Event()
        self.thread = None
        self._last_lookup = 0.0
        self._nodes = {}            # node_id -> (ip, port)
        self._tokens = {}           # ip -> token bytes
        self._secret = os.urandom(16)
        self._nodes_lock = threading.Lock()

    # -- lifecycle -------------------------------------------------------
    def start(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", self.port))
            sock.settimeout(1.0)
            self.sock = sock
        except OSError:
            self.sock = None
            return self

        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        threading.Thread(target=self._bootstrap, daemon=True).start()
        self._log(f"[cyan]DHT listening on UDP {self.port}[/]")
        return self

    def stop(self):
        self.stop_event.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _log(self, message):
        if self.console is not None:
            try:
                self.console.log(message)
            except Exception:
                pass

    # -- receive loop ----------------------------------------------------
    def _loop(self):
        while not self.stop_event.is_set():
            sock = self.sock
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                self._maybe_lookup()
                continue
            except OSError:
                break
            try:
                message = bencodepy.decode(data)
            except Exception:
                continue
            try:
                self._handle(message, addr)
            except Exception:
                continue

    def _maybe_lookup(self):
        now = time.monotonic()
        if now - self._last_lookup < 45:
            return
        self._last_lookup = now
        self.get_peers()

    # -- outgoing queries ------------------------------------------------
    def _query(self, addr, name, args):
        message = {
            b"t": os.urandom(2),
            b"y": b"q",
            b"q": name,
            b"a": args,
        }
        self._send(addr, message)

    def _send(self, addr, message):
        if self.sock is None:
            return
        try:
            self.sock.sendto(bencodepy.encode(message), addr)
        except Exception:
            pass

    def _reply(self, addr, token, values):
        self._send(addr, {b"t": token, b"y": b"r", b"r": values})

    def bootstrap(self):
        for host, port in config.DHT_BOOTSTRAP:
            try:
                ip = socket.gethostbyname(host)
            except OSError:
                continue
            addr = (ip, port)
            self._query(addr, b"find_node", {
                b"id": self.node_id,
                b"target": self.node_id,
            })
            self._query(addr, b"get_peers", {
                b"id": self.node_id,
                b"info_hash": self.info_hash,
            })

    def _bootstrap(self):
        self.bootstrap()
        while not self.stop_event.is_set():
            for _ in range(90):
                if self.stop_event.is_set():
                    return
                time.sleep(1)
            self.bootstrap()

    def get_peers(self):
        with self._nodes_lock:
            nodes = list(self._nodes.values())
        if not nodes:
            self.bootstrap()
            return
        for ip, port in nodes[:24]:
            self._query((ip, port), b"get_peers", {
                b"id": self.node_id,
                b"info_hash": self.info_hash,
            })

    def _announce(self, addr, token):
        self._query(addr, b"announce_peer", {
            b"id": self.node_id,
            b"info_hash": self.info_hash,
            b"port": self.port,
            b"token": token,
            b"implied_port": 0,
        })

    # -- incoming messages -----------------------------------------------
    def _handle(self, message, addr):
        if not isinstance(message, dict):
            return
        kind = message.get(b"y")
        if kind == b"q":
            self._handle_query(message, addr)
        elif kind == b"r":
            self._handle_response(message, addr)

    def _handle_query(self, message, addr):
        name = message.get(b"q")
        token = message.get(b"t", b"")
        if name == b"ping":
            self._reply(addr, token, {b"id": self.node_id})
        elif name == b"find_node":
            self._reply(addr, token, {
                b"id": self.node_id,
                b"nodes": self._compact_nodes(),
            })
        elif name == b"get_peers":
            self._reply(addr, token, {
                b"id": self.node_id,
                b"token": self._token(addr[0]),
                b"nodes": self._compact_nodes(),
            })
        elif name == b"announce_peer":
            self._reply(addr, token, {b"id": self.node_id})

    def _handle_response(self, message, addr):
        body = message.get(b"r", {})
        if not isinstance(body, dict):
            return
        if b"nodes" in body:
            self._add_nodes(body[b"nodes"])
        if b"values" in body:
            peers = self._parse_values(body[b"values"])
            if peers:
                try:
                    self.on_peers(peers)
                except Exception:
                    pass
        token = body.get(b"token")
        if isinstance(token, bytes):
            self._tokens[addr[0]] = token
            self._announce(addr, token)

    # -- routing table helpers -------------------------------------------
    def _token(self, ip):
        return hashlib.sha1(
            self._secret + ip.encode("utf-8", "ignore")
        ).digest()[:4]

    def _add_nodes(self, blob):
        if not isinstance(blob, bytes):
            return
        with self._nodes_lock:
            for i in range(0, len(blob) - 25, 26):
                node_id = blob[i:i + 20]
                ip = ".".join(str(b) for b in blob[i + 20:i + 24])
                port = int.from_bytes(blob[i + 24:i + 26], "big")
                if port and ip != "0.0.0.0":
                    self._nodes[node_id] = (ip, port)
                if len(self._nodes) > 400:
                    break

    def _compact_nodes(self):
        with self._nodes_lock:
            nodes = list(self._nodes.items())[:8]
        out = bytearray()
        for node_id, (ip, port) in nodes:
            try:
                out += node_id + socket.inet_aton(ip) + port.to_bytes(2, "big")
            except OSError:
                continue
        return bytes(out)

    @staticmethod
    def _parse_values(values):
        peers = []
        if isinstance(values, list):
            for value in values:
                if isinstance(value, bytes) and len(value) >= 6:
                    ip = ".".join(str(b) for b in value[:4])
                    port = int.from_bytes(value[4:6], "big")
                    if port:
                        peers.append((ip, port))
                elif isinstance(value, dict):
                    ip = value.get(b"ip", b"")
                    port = value.get(b"port", 0)
                    if isinstance(ip, bytes):
                        ip = ip.decode("utf-8", "replace")
                    if ip and port:
                        peers.append((ip, int(port)))
        return peers
