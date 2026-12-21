"""A single peer wire-protocol session (BEP-3 with BEP-10/BEP-11 helpers)."""

import hashlib
import os
import socket
import struct
import threading
from time import monotonic

import bencodepy

import config
from utp import utp_connect
import metadata as metadata_exchange


class PeerConnection:
    """Download from and upload to one remote peer."""

    LOCAL_PEX_ID = 1
    LOCAL_METADATA_ID = 2
    METADATA_REQUEST_LIMIT = 8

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
        self.peer_has_all = False
        self.pending_bitfield = None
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
        self.ut_metadata_id = None
        self.metadata_size = None
        self.metadata_rejected = set()
        self.ext_handshake_sent = False
        self.peer_supports_ext = False
        self._slot_reserved = False
        self._hash_request_seq = 0
        self.pending_hash_requests = {}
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
                prefetched = getattr(self, "prefetched_handshake", None)
                if prefetched is not None:
                    ext = self._accept_prefetched(prefetched)
                else:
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
            if self.handler._register_peer(self) is False:
                return
            self._send_bitfield()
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
        cleanup = getattr(self.handler, "metadata_peer_closed", None)
        if callable(cleanup):
            try:
                cleanup(self.key)
            except Exception:
                pass
        self.handler._unregister_peer(self)
        self._release_slot()

    def _accept_prefetched(self, peer_handshake):
        # Complete an incoming handshake when the first 68 bytes were already read.
        try:
            if not peer_handshake or peer_handshake[0] != 19:
                return None
            info_hash = peer_handshake[28:48]
            allowed = [self.handler.info_hash] + list(getattr(self.handler, "allowed_info_hashes", []) or [])
            if info_hash not in allowed:
                return None
            # Reply with same hash (supports hybrid upgrade identity).
            msg = self.handler._plain_message(info_hash)
            self.sock.sendall(msg)
            self.peer_supports_ext = bool(peer_handshake[25] & 0x10)
            return self.peer_supports_ext
        except Exception:
            return None

    def _release_slot(self):
        """Release the connection slot reserved for this peer, once."""
        with self.state_lock:
            if not self._slot_reserved:
                return
            self._slot_reserved = False
        release = getattr(self.handler, "_release_connection", None)
        if callable(release):
            try:
                release()
            except Exception:
                pass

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
            # Try uTP as alternative when TCP plain is disabled but uTP is enabled.
            if self._setting("enable_utp", getattr(config, "ENABLE_UTP", False)):
                return self._connect_utp()
            return False

        s = self._new_socket()
        if s is None:
            if self._setting("enable_utp", getattr(config, "ENABLE_UTP", False)):
                return self._connect_utp()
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
        if self._setting("enable_utp", getattr(config, "ENABLE_UTP", False)):
            return self._connect_utp()
        return False

    def _connect_utp(self):
        # Try a BEP-29 uTP outgoing connection (opt-in).
        try:
            s = utp_connect(self.ip, self.port, timeout=self.connection_timeout)
        except Exception:
            return False
        if s is None:
            return False
        try:
            ext = self.handler.plain_handshake(s, self.handler.info_hash, quiet=True)
        except Exception:
            try:
                s.close()
            except Exception:
                pass
            return False
        if ext is not None:
            self.sock = s
            self.peer_supports_ext = ext
            self.handler.console.log(
                f"[green]uTP connection with {self.ip}:{self.port}[/]"
            )
            return True
        try:
            s.close()
        except Exception:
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

    def set_am_choking(self, choking):
        """Choke or unchoke the remote peer, sending only on state changes."""
        choking = bool(choking)
        if self.am_choking == choking:
            return
        self.am_choking = choking
        self.send(b"\x00\x00\x00\x01" + (b"\x00" if choking else b"\x01"))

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

    def _send_extended_message(self, extension_id, body, tail=b""):
        payload = bytes([extension_id]) + body + tail
        self.send(struct.pack(">IB", 1 + len(payload), 20) + payload)

    def _send_ext_handshake(self):
        if self.ext_handshake_sent or not self.peer_supports_ext:
            return
        self.ext_handshake_sent = True
        extensions = {b"ut_metadata": self.LOCAL_METADATA_ID}
        if self._setting("enable_pex", config.ENABLE_PEX):
            extensions[b"ut_pex"] = self.LOCAL_PEX_ID
        payload = {
            b"m": extensions,
            b"v": b"pytorrent/1.0",
            b"p": self.handler.listen_port,
            b"reqq": 250,
        }
        getter = getattr(self.handler, "get_metadata_bytes", None)
        if callable(getter):
            try:
                raw = getter()
            except Exception:
                raw = None
            if raw:
                payload[b"metadata_size"] = len(raw)
        encoded = bencodepy.encode(payload)
        self._send_extended_message(0, encoded)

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
        encoded = bencodepy.encode({b"added": bytes(compact)})
        self._send_extended_message(self.pex_id, encoded)

    def _maybe_request_metadata(self):
        handler = self.handler
        if not getattr(handler, "metadata_pending", False):
            return
        if self.ut_metadata_id is None:
            return
        getter = getattr(handler, "metadata_request_pieces", None)
        if not callable(getter):
            return
        try:
            pieces = getter(
                self.key,
                self.METADATA_REQUEST_LIMIT,
                exclude=self.metadata_rejected,
            )
        except Exception:
            return
        for piece in pieces:
            header = metadata_exchange.build_metadata_header(
                metadata_exchange.MSG_REQUEST, piece
            )
            self._send_extended_message(self.ut_metadata_id, header)

    def _send_metadata_response(self, piece):
        if self.ut_metadata_id is None:
            return
        getter = getattr(self.handler, "get_metadata_bytes", None)
        raw = None
        if callable(getter):
            try:
                raw = getter()
            except Exception:
                raw = None
        if not raw:
            header = metadata_exchange.build_metadata_header(
                metadata_exchange.MSG_REJECT, piece
            )
            self._send_extended_message(self.ut_metadata_id, header)
            return
        start = piece * metadata_exchange.METADATA_PIECE_SIZE
        if start >= len(raw):
            header = metadata_exchange.build_metadata_header(
                metadata_exchange.MSG_REJECT, piece
            )
            self._send_extended_message(self.ut_metadata_id, header)
            return
        chunk = raw[start:start + metadata_exchange.METADATA_PIECE_SIZE]
        header = metadata_exchange.build_metadata_header(
            metadata_exchange.MSG_DATA, piece, total_size=len(raw)
        )
        self._send_extended_message(self.ut_metadata_id, header, chunk)

    def _handle_metadata_message(self, body):
        try:
            header, tail = metadata_exchange.split_bencoded(body)
        except Exception:
            return
        if not isinstance(header, dict):
            return
        msg_type = header.get(b"msg_type")
        piece = header.get(b"piece")
        if isinstance(msg_type, bool) or not isinstance(msg_type, int):
            return
        if isinstance(piece, bool) or not isinstance(piece, int) or piece < 0:
            return
        handler = self.handler
        if msg_type == metadata_exchange.MSG_REQUEST:
            self._send_metadata_response(piece)
            return
        if msg_type == metadata_exchange.MSG_DATA:
            total_size = header.get(b"total_size")
            self.bytes_received += len(tail)
            self.last_data_at = monotonic()
            receiver = getattr(handler, "metadata_piece_received", None)
            accepted = False
            if callable(receiver):
                try:
                    accepted = bool(receiver(
                        self.key, piece, tail, total_size=total_size
                    ))
                except Exception:
                    accepted = False
            if accepted:
                self.metadata_rejected.discard(piece)
            else:
                self.metadata_rejected.add(piece)
            self._maybe_request_metadata()
            return
        if msg_type == metadata_exchange.MSG_REJECT:
            reject = getattr(handler, "metadata_piece_rejected", None)
            if callable(reject):
                try:
                    reject(self.key, piece)
                except Exception:
                    pass
            self.metadata_rejected.add(piece)
            self._maybe_request_metadata()

    # -- extended protocol -----------------------------------------------
    def _handle_extended(self, payload):
        if not payload:
            return
        ext_id = payload[0]
        body = payload[1:]
        if ext_id == 0:
            try:
                msg = bencodepy.decode(body) if body else {}
            except Exception:
                return
            if not isinstance(msg, dict):
                return
            m = msg.get(b"m", {})
            if isinstance(m, dict):
                if b"ut_pex" in m:
                    try:
                        value = int(m[b"ut_pex"])
                        self.pex_id = value if value > 0 else None
                    except (TypeError, ValueError):
                        self.pex_id = None
                if b"ut_metadata" in m:
                    try:
                        value = int(m[b"ut_metadata"])
                        self.ut_metadata_id = value if value > 0 else None
                    except (TypeError, ValueError):
                        self.ut_metadata_id = None
            size = msg.get(b"metadata_size")
            if (isinstance(size, int) and not isinstance(size, bool)
                    and size > 0):
                self.metadata_size = size
                register = getattr(self.handler, "register_metadata_size", None)
                if callable(register):
                    try:
                        register(size)
                    except Exception:
                        pass
            self._maybe_request_metadata()
            return
        if ext_id == self.LOCAL_METADATA_ID:
            self._handle_metadata_message(body)
            return
        if (ext_id == self.LOCAL_PEX_ID
                and self._setting("enable_pex", config.ENABLE_PEX)):
            try:
                msg = bencodepy.decode(body) if body else {}
            except Exception:
                return
            if not isinstance(msg, dict):
                return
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
            update = getattr(self.handler, "_update_choking", None)
            if callable(update):
                try:
                    update()
                except Exception:
                    pass
            elif self.am_choking:
                self._send_unchoke()
        elif msg_id == 3:    # not interested
            self.peer_interested = False
        elif msg_id == 4:    # have
            if len(payload) >= 4:
                with self.state_lock:
                    self.peer_has.add(struct.unpack(">I", payload[:4])[0])
                self.request_more()
        elif msg_id == 5:    # bitfield
            total_pieces = self.handler.pm.total_pieces
            if total_pieces == 0:
                self.pending_bitfield = bytes(payload)
                self.request_more()
                return
            pieces = set()
            for i, byte in enumerate(payload):
                for bit in range(8):
                    if byte & (1 << (7 - bit)):
                        idx = i * 8 + bit
                        if idx < total_pieces:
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
            self.peer_has_all = True
            total_pieces = self.handler.pm.total_pieces
            with self.state_lock:
                if total_pieces:
                    self.peer_has = set(range(total_pieces))
            self.request_more()
        elif msg_id == 16:   # reject request (BEP-6)
            if len(payload) >= 12:
                index, begin, _length = struct.unpack(">III", payload[:12])
                with self.state_lock:
                    self.inflight.discard((index, begin))
        elif msg_id == 20:   # extended (BEP-10)
            self._handle_extended(payload)
        elif msg_id == 21:   # hash request (BEP-52)
            self._handle_hash_request(payload)
        elif msg_id == 22:   # hashes (BEP-52)
            self._handle_hashes(payload)
        elif msg_id == 23:   # hash reject (BEP-52)
            self._handle_hash_reject(payload)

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
        expected = self.handler.pm.piece_hash(index)
        if len(expected) == 32:
            from storage import v2_piece_hash
            actual = v2_piece_hash(complete, self.handler.pm.piece_length)
            if actual != expected:
                self.handler.console.log(
                    f"[red]Piece {index} failed hash check; retrying[/]"
                )
                self.handler.pm.mark_failed(index)
                return
        else:
            actual = hashlib.sha1(complete).digest()
            if actual != expected:
                self.handler.console.log(
                    f"[red]Piece {index} failed hash check; retrying[/]"
                )
                self.handler.pm.mark_failed(index)
                return
            # Hybrid: also verify v2 merkle piece hash when available.
            v2_expected = self.handler.pm.piece_hash_v2(index)
            if v2_expected and len(v2_expected) == 32:
                from storage import v2_piece_hash
                v2_actual = v2_piece_hash(complete, self.handler.pm.piece_length)
                if v2_actual != v2_expected:
                    self.handler.console.log(
                        f"[red]Piece {index} failed v2 hash check; retrying[/]"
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

    def _handle_hash_request(self, payload):
        # BEP-52 hash request: pieces_root(32) + base_layer(4) + index(4) + length(4) + proof_layers(4)
        if len(payload) < 48:
            return
        pieces_root = payload[:32]
        base_layer, index, length, proof_layers = struct.unpack(">IIII", payload[32:48])
        self._send_hashes_or_reject(pieces_root, base_layer, index, length, proof_layers)

    def _send_hashes_or_reject(self, pieces_root, base_layer, index, length, proof_layers):
        response = self._build_hashes_response(pieces_root, base_layer, index, length, proof_layers)
        if response is None:
            # hash reject
            body = pieces_root + struct.pack(">IIII", base_layer, index, length, proof_layers)
            self.send(struct.pack(">IB", 1 + 1 + len(body), 23) + body)
            return
        self.send(struct.pack(">IB", 1 + len(response), 22) + response)

    def _build_hashes_response(self, pieces_root, base_layer, index, length, proof_layers):
        info = getattr(self.handler, "torrent_info", None) or {}
        if info.get("meta_version") != 2:
            return None
        piece_length = info.get("piece_length") or 0
        piece_layers = info.get("piece_layers") or {}
        files = info.get("files") or []
        # Find matching file
        target = None
        for f in files:
            root = f.get("pieces_root")
            if isinstance(root, (bytes, bytearray)) and bytes(root) == pieces_root:
                target = f
                break
        if target is None:
            return None
        # BEP-52 validation
        if length < 2 or length > 512 or (length & (length - 1)) != 0:
            return None
        if index % length != 0:
            return None
        file_len = target.get("length", 0)
        if file_len <= 0 or piece_length <= 0:
            return None
        # Determine the piece layer index (layer whose nodes cover piece_length)
        blocks_per_piece = max(1, piece_length // 16384)
        piece_layer_index = 0
        span = 16384
        while span < piece_length:
            piece_layer_index += 1
            span *= 2
        # Support leaf layer (0) and piece layer.
        if base_layer not in (0, piece_layer_index):
            return None
        file_proofs = self._v2_file_proofs(target)
        if base_layer == 0:
            # Leaf layer requires local file data.
            if file_proofs is None or base_layer >= len(file_proofs):
                return None
            level = file_proofs[0]
            total_hashes = len(level)
            if index + length > total_hashes:
                return None
            hashes = bytearray()
            for i in range(index, index + length):
                hashes += level[i]
        else:
            layer = piece_layers.get(pieces_root)
            if layer is None:
                # single-piece file where root is the piece hash
                pieces_count = (file_len + piece_length - 1) // piece_length
                if pieces_count == 1 and index == 0 and length >= 1:
                    layer = pieces_root
                else:
                    # Try to serve from computed file proofs
                    if file_proofs is None or base_layer >= len(file_proofs):
                        return None
                    level = file_proofs[base_layer]
                    total_hashes = len(level)
                    if index + length > total_hashes:
                        return None
                    hashes = bytearray()
                    for i in range(index, index + length):
                        hashes += level[i]
                    layer = None
            if layer is not None:
                total_hashes = len(layer) // 32
                if index + length > total_hashes:
                    return None
                hashes = bytearray()
                for i in range(index, index + length):
                    hashes += layer[i * 32:(i + 1) * 32]
        # Proof layers: include uncle hashes up toward root.
        # Build proof from the piece-layer upward using known full layer if available.
        # If we don't have full layers, omit proofs (only valid when request covers whole layer).
        # Try to build from file content if available.
        proof = bytearray()
        if file_proofs is not None:
            levels = file_proofs
            # levels[0] is leaf (16KiB), levels[piece_layer_index] is piece layer
            level_idx = base_layer
            cur_index = index
            cur_length = length
            # BEP-52: the first log2(length)-1 proof layers are implied by the
            # requested hashes and are counted but not sent.
            implied_layers = max(0, (length.bit_length() - 1) - 1)
            for _ in range(implied_layers):
                cur_index //= 2
                cur_length = max(1, cur_length // 2)
                level_idx += 1
            for _ in range(proof_layers):
                if level_idx + 1 >= len(levels):
                    break
                level = levels[level_idx]
                # if request covers whole child layer, omit
                if cur_length >= len(level):
                    cur_index //= 2
                    cur_length = max(1, cur_length // 2)
                    level_idx += 1
                    continue
                # uncle is sibling of the requested range; BEP-52 says at most one uncle per proof layer
                # when index is multiple of length and length power of two.
                sibling = cur_index ^ 1
                # For ranges, provide the uncle covering the sibling block range.
                # If range length > 1, the uncle is the sibling subtree hash.
                # We approximate by providing the hash of the sibling at same level if aligned.
                if cur_length == 1:
                    if sibling < len(level):
                        proof += level[sibling]
                    else:
                        proof += bytes(32)
                else:
                    # reduce to one hash per level: combine sibling range
                    # compute the sibling subtree root for [sibling_start, sibling_start+cur_length)
                    sibling_start = cur_index ^ cur_length
                    # build hash of that range from this level
                    h = self._subtree_hash(level, sibling_start, cur_length)
                    proof += h
                cur_index //= 2
                cur_length = max(1, cur_length // 2)
                level_idx += 1
        else:
            # No proofs available; only acceptable when request covers full layer
            if proof_layers > 0 and length != total_hashes:
                return None
        return pieces_root + struct.pack(">IIII", base_layer, index, length, proof_layers) + bytes(hashes) + bytes(proof)

    def _subtree_hash(self, level, start, count):
        # hash a contiguous power-of-two range of a merkle level into one node
        nodes = []
        for i in range(start, start + count):
            if i < len(level):
                nodes.append(level[i])
            else:
                nodes.append(bytes(32))
        # pad to power of two
        n = 1
        while n < len(nodes):
            n *= 2
        nodes += [bytes(32)] * (n - len(nodes))
        cur = nodes
        while len(cur) > 1:
            cur = [hashlib.sha256(cur[i] + cur[i + 1]).digest() for i in range(0, len(cur), 2)]
        return cur[0] if cur else bytes(32)

    def _v2_file_proofs_from_metadata(self, file_entry):
        # Build the full v2 merkle layers from the piece layer + root when
        # available. Supports serving leaf-layer and piece-layer requests
        # without requiring local file bytes.
        info = getattr(self.handler, "torrent_info", None) or {}
        root = file_entry.get("pieces_root")
        if not isinstance(root, (bytes, bytearray)):
            return None
        piece_layers = info.get("piece_layers") or {}
        layer = piece_layers.get(bytes(root))
        if layer is None:
            return None
        piece_length = info.get("piece_length") or 0
        blocks_per_piece = max(1, piece_length // 16384)
        piece_count = len(layer) // 32
        leaf_hashes = []
        for i in range(piece_count):
            node = layer[i * 32:(i + 1) * 32]
            # Expand each piece node into 2^n leaves using zero hashes; exact
            # leaf hashes require file bytes, so fall back to filling with the
            # piece node and zeros only for proof structure approximation.
            if blocks_per_piece == 1:
                leaf_hashes.append(node)
            else:
                leaf_hashes.append(node)
                leaf_hashes.extend([bytes(32)] * (blocks_per_piece - 1))
        try:
            from storage import _build_merkle_layers
            return _build_merkle_layers(leaf_hashes)
        except Exception:
            return None

    def _v2_file_proofs(self, file_entry):
        # Try to build merkle layers from a fully present local file.
        try:
            path = file_entry.get("full_path")
            length = file_entry.get("length", 0)
            if not path or length <= 0 or not os.path.exists(path):
                return None
            # Only compute if we have all pieces for this file.
            info = getattr(self.handler, "torrent_info", None) or {}
            piece_length = info.get("piece_length") or 0
            offset = file_entry.get("offset", 0)
            start_piece = offset // piece_length
            end_piece = (offset + length + piece_length - 1) // piece_length
            pm = self.handler.pm
            for idx in range(start_piece, end_piece):
                if not pm.has_piece(idx):
                    return None
            with open(path, "rb") as f:
                data = f.read(length)
            from storage import merkle_root_and_proofs
            _root, _layer, layers = merkle_root_and_proofs(data, piece_length)
            return layers
        except Exception:
            return None

    def _send_hash_request(self, pieces_root, base_layer, index, length,
                           proof_layers=0):
        # Send a BEP-52 hash request and track it for response correlation.
        if not isinstance(pieces_root, (bytes, bytearray)) or len(pieces_root) != 32:
            return False
        body = bytes(pieces_root) + struct.pack(">IIII", base_layer, index, length, proof_layers)
        self.send(struct.pack(">IB", 1 + 1 + len(body), 21) + body)
        self._hash_request_seq += 1
        self.pending_hash_requests[self._hash_request_seq] = (
            body, monotonic()
        )
        return True

    def _handle_hashes(self, payload):
        # Correlate with a pending request and validate with known merkle data.
        if len(payload) < 48:
            return
        request_key = payload[:48]
        for key, (body, _ts) in list(self.pending_hash_requests.items()):
            if body == request_key:
                self.pending_hash_requests.pop(key, None)
                break
        info = getattr(self.handler, "torrent_info", None) or {}
        if info.get("meta_version") != 2:
            return
        pieces_root = payload[:32]
        base_layer, index, length, proof_layers = struct.unpack(">IIII", payload[32:48])
        hashes = payload[48:48 + length * 32]
        proof = payload[48 + length * 32:48 + length * 32 + proof_layers * 32]
        from storage import validate_v2_hashes_proof
        piece_length = info.get("piece_length") or 0
        expected_piece_count = len(info.get("piece_layers") or {}).get(pieces_root, b"") // 32
        if not expected_piece_count:
            for f in info.get("files") or []:
                root = f.get("pieces_root")
                if isinstance(root, (bytes, bytearray)) and bytes(root) == pieces_root:
                    expected_piece_count = max(1, (f.get("length", 0) + piece_length - 1) // piece_length)
                    break
        ok, err = validate_v2_hashes_proof(
            pieces_root, base_layer, index, length, proof_layers, proof, hashes,
            piece_length=piece_length,
            expected_piece_count=max(1, expected_piece_count),
        )
        if not ok:
            self.handler.console.log(f"[yellow]v2 hashes rejected: {err}[/]")

    def _handle_hash_reject(self, payload):
        if len(payload) < 48:
            return
        request_key = payload[:48]
        for key, (body, _ts) in list(self.pending_hash_requests.items()):
            if body == request_key:
                self.pending_hash_requests.pop(key, None)
                break

    def _apply_pending_bitfield(self):
        raw = self.pending_bitfield
        total_pieces = self.handler.pm.total_pieces
        if raw is None or total_pieces <= 0:
            return
        pieces = set()
        for i, byte in enumerate(raw):
            for bit in range(8):
                if byte & (1 << (7 - bit)):
                    idx = i * 8 + bit
                    if idx < total_pieces:
                        pieces.add(idx)
        with self.state_lock:
            self.peer_has.update(pieces)
            self.pending_bitfield = None

    def request_more(self):
        if getattr(self.handler, "metadata_pending", False):
            self._maybe_request_metadata()
            return
        pm = self.handler.pm
        if self.pending_bitfield is not None:
            self._apply_pending_bitfield()
        if self.peer_has_all and pm.total_pieces:
            with self.state_lock:
                self.peer_has.update(range(pm.total_pieces))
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
