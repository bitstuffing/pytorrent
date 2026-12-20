"""A single peer wire-protocol session (BEP-3 with BEP-10/BEP-11 helpers)."""

import hashlib
import socket
import struct
import threading
from time import monotonic

import bencodepy

import config


class PeerConnection:
    """Download from and upload to one remote peer."""

    def __init__(self, handler, ip, port, sock=None, settings=None,
                 download_limiter=None, upload_limiter=None):
        self.handler = handler
        self.ip = ip
        self.port = port
        self.key = (ip, port)
        self.sock = sock
        self.incoming = sock is not None
        self.settings = settings
        self.download_limiter = download_limiter
        self.upload_limiter = upload_limiter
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
        self.connection_timeout = float(
            self._setting("connection_timeout", 15) or 15
        )
        self.idle_drop = float(self._setting("peer_idle_drop", 90) or 90)

    def _setting(self, name, default):
        settings = self.settings
        if settings is not None:
            if isinstance(settings, dict):
                value = settings.get(name)
                if value is not None:
                    return value
            else:
                value = getattr(settings, name, None)
                if value is not None:
                    return value
        config_name = name.upper()
        if hasattr(config, config_name):
            return getattr(config, config_name)
        return default

    def _read_timeout(self):
        if self.settings is not None:
            return max(1.0, self.connection_timeout, self.idle_drop)
        return max(180, config.MAX_TIMEOUT_PER_CONNECTION * 3)

    # -- lifecycle -------------------------------------------------------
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
                    self.sock.settimeout(self._read_timeout())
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

    # -- connection setup ------------------------------------------------
    def _connect(self):
        if self._setting("enable_encrypted", config.ENABLE_ENCRYPTED):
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

        if not self._setting("enable_plain", config.ENABLE_PLAIN):
            return False

        s = self._new_socket()
        if s is None:
            return False
        ext = self.handler.plain_handshake(s, self.handler.info_hash, quiet=True)
        if ext is not None:
            self.sock = s
            self.peer_supports_ext = ext
            if ext is not False:
                self.handler.console.log(
                    f"[green]Plain connection with {self.ip}:{self.port}[/]"
                )
            return True
        try:
            s.close()
        except OSError:
            pass
        return False

    def _new_socket(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.connection_timeout)
            s.connect((self.ip, self.port))
            s.settimeout(self._read_timeout())
            return s
        except OSError:
            return None

    # -- framing and transport -------------------------------------------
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
            if (self.upload_limiter is not None and len(message) > 5
                    and message[4] == 7):
                self.upload_limiter.acquire(max(0, len(message) - 13))
            if self.rc4_out:
                message = self.rc4_out.crypt(message)
            try:
                self.sock.sendall(message)
                self.last_send = monotonic()
            except OSError:
                self.alive = False

    # -- outbound messages -----------------------------------------------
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
        if (not self._setting("enable_pex", config.ENABLE_PEX)
                or self.ext_handshake_sent or not self.peer_supports_ext):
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
        if (not self._setting("enable_pex", config.ENABLE_PEX)
                or self.pex_id is None):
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

    # -- extended protocol -----------------------------------------------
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
        if (ext_id == 1 and isinstance(msg, dict)
                and self._setting("enable_pex", config.ENABLE_PEX)):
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

    # -- inbound messages ------------------------------------------------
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
        if self.download_limiter is not None:
            self.download_limiter.acquire(len(payload))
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
            max_inflight = int(self._setting(
                "max_inflight_endgame" if pm.endgame else "max_inflight",
                config.MAX_INFLIGHT_ENDGAME if pm.endgame else config.MAX_INFLIGHT,
            ))
            request_batch = max(1, int(self._setting(
                "request_batch", config.REQUEST_BATCH
            )))
            want = min(
                max(0, max_inflight - len(self.inflight)),
                request_batch,
            )
            if want == 0:
                return
            requests_out = pm.next_requests(self.peer_has, want, self.inflight)
            for index, begin, length in requests_out:
                self.inflight.add((index, begin))
        for index, begin, length in requests_out:
            self.send(struct.pack(">IBIII", 13, 6, index, begin, length))
