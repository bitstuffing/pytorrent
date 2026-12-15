import hashlib
import os
import random
import secrets
import select
import struct
import time

import config


class RC4State:
    """RC4 stream cipher (pure Python) used by MSE/PE."""

    def __init__(self, key):
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + key[i % len(key)]) % 256
            self.S[i], self.S[j] = self.S[j], self.S[i]
        self.i = 0
        self.j = 0

    def crypt(self, data):
        out = bytearray(len(data))
        S = self.S
        i = self.i
        j = self.j
        for k in range(len(data)):
            i = (i + 1) & 0xFF
            j = (j + S[i]) & 0xFF
            S[i], S[j] = S[j], S[i]
            out[k] = data[k] ^ S[(S[i] + S[j]) & 0xFF]
        self.i = i
        self.j = j
        return bytes(out)

    def discard(self, n):
        self.crypt(bytearray(n))

    def clone(self):
        other = RC4State.__new__(RC4State)
        other.S = self.S.copy()
        other.i = self.i
        other.j = self.j
        return other


class HandshakeHandler:
    """
    BitTorrent handshake (plain) and MSE/PE encrypted handshake.

    MSE is implemented with stdlib only: 768-bit MODP Diffie-Hellman,
    SHA-1 and RC4.  The VC synchronization (PadB length is unknown) follows
    BEP-8: try every possible PadB length until the encrypted VC is found.
    """

    # 768-bit MODP prime used by MSE/PE (Oakley group 1).  Do not replace it
    # with the RFC 3526 group: peers such as libtorrent and aria2 use this one.
    P_HEX = (
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B225"
        "14A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F"
        "44C42E9A63A36210000000000090563"
    )
    P_INT = int(P_HEX, 16)
    G_INT = 2
    KEY_SIZE = 96          # 768-bit DH -> 96 bytes
    MAX_PAD = 512          # PadA / PadB / PadC / PadD maximum
    VC = b"\x00" * 8
    BT_HANDSHAKE_LEN = 68  # 1 + 19 + 8 + info_hash(20) + peer_id(20)

    def __init__(self, console, peer_ip=None, peer_port=None, enable_plain=True):
        self.console = console
        self.peer_ip = peer_ip
        self.peer_port = peer_port
        self.enable_plain = enable_plain
        self.peer_id = self.generate_peer_id().encode("utf-8")
        self.console.log(f"Generated Peer ID: {self.peer_id.decode('utf-8')}")

    def _inc_stat(self, key, value=1):
        stats = getattr(self, "stats", None)
        lock = getattr(self, "stats_lock", None)
        if not isinstance(stats, dict):
            return
        if lock is None:
            stats[key] = stats.get(key, 0) + value
            return
        with lock:
            stats[key] = stats.get(key, 0) + value

    # ------------------------------------------------------------------
    # Low-level socket helpers
    # ------------------------------------------------------------------
    def recv_exactly(self, s, num_bytes):
        buf = b""
        while len(buf) < num_bytes:
            data = s.recv(num_bytes - len(buf))
            if not data:
                return None
            buf += data
        return buf

    def _recv_some(self, s, timeout=2.0, max_bytes=4096):
        try:
            ready, _, _ = select.select([s], [], [], timeout)
        except (TypeError, ValueError, OSError):
            # Support non-selectable stream objects (used in tests).
            try:
                return s.recv(max_bytes)
            except OSError:
                return None
        if not ready:
            return None
        try:
            return s.recv(max_bytes)
        except OSError:
            return None

    @staticmethod
    def generate_peer_id():
        return "-PC0001-" + "".join(str(random.randint(0, 9)) for _ in range(12))

    @staticmethod
    def sha1_bytes(x):
        return hashlib.sha1(x).digest()

    # ------------------------------------------------------------------
    # Plain handshake
    # ------------------------------------------------------------------
    def plain_handshake(self, sock, info_hash, quiet=False):
        try:
            sock.settimeout(10)
            protocol_name = b"BitTorrent protocol"
            reserved_bytes = bytearray(8)
            reserved_bytes[5] = 0x10  # BEP-10 extension protocol
            handshake_message = (
                bytes([19]) + protocol_name + bytes(reserved_bytes) + info_hash + self.peer_id
            )

            sock.sendall(handshake_message)
            peer_handshake = self.recv_exactly(sock, len(handshake_message))
            if not peer_handshake or peer_handshake[28:48] != info_hash:
                self._inc_stat("plain_fail")
                if not quiet:
                    self.console.log("[red]Plain handshake failed or info hash mismatch[/]")
                return False

            self.peer_ext = bool(peer_handshake[25] & 0x10)
            self._inc_stat("plain_ok")
            if not quiet:
                self.console.log("[green]Plain handshake successful[/]")
            return self.peer_ext

        except Exception as e:
            self._inc_stat("plain_fail")
            if not quiet:
                self.console.log(f"[red]Error during plain handshake: {e}[/]")
            return None

    def accept_plain(self, sock, info_hash):
        """Server side of the BitTorrent handshake (peer connected to us).

        Returns the peer's extension-protocol flag (bool) on success, None on
        failure.
        """
        try:
            peer_handshake = self.recv_exactly(sock, 68)
            if not peer_handshake or peer_handshake[0] != 19:
                return None
            if peer_handshake[28:48] != info_hash:
                self.console.log("[red]Incoming handshake info hash mismatch[/]")
                return None
            protocol_name = b"BitTorrent protocol"
            reserved_bytes = bytearray(8)
            reserved_bytes[5] = 0x10  # BEP-10 extension protocol
            sock.sendall(
                bytes([19])
                + protocol_name
                + bytes(reserved_bytes)
                + info_hash
                + self.peer_id
            )
            self.peer_ext = bool(peer_handshake[25] & 0x10)
            self.console.log("[green]Incoming handshake successful[/]")
            return self.peer_ext
        except Exception as e:
            self.console.log(f"[red]Error during incoming handshake: {e}[/]")
            return None

    # ------------------------------------------------------------------
    # MSE/PE encrypted handshake (pure Python)
    # ------------------------------------------------------------------
    def _dh_private(self):
        # 768-bit exponent; keep it in [2, p-2]
        return secrets.randbits(self.KEY_SIZE * 8) % (self.P_INT - 3) + 2

    def _dh_public(self, private):
        return pow(self.G_INT, private, self.P_INT)

    def _dh_shared(self, private, peer_public):
        shared = pow(peer_public, private, self.P_INT)
        return shared.to_bytes(self.KEY_SIZE, "big")

    @staticmethod
    def _mse_hash(label, *parts):
        data = label + b"".join(parts)
        return hashlib.sha1(data).digest()

    def _mse_read_more(self, s, rc4_in, decrypted, needed):
        while len(decrypted) < needed:
            chunk = self._recv_some(s, timeout=3.0)
            if not chunk:
                raise RuntimeError("MSE stream closed while reading handshake")
            decrypted += rc4_in.crypt(chunk)
        return decrypted

    def _mse_read_more_raw(self, s, payload, needed):
        """Read payload that the peer selected to send in plaintext mode."""
        while len(payload) < needed:
            chunk = self._recv_some(s, timeout=3.0)
            if not chunk:
                raise RuntimeError("MSE stream closed while reading handshake")
            payload += chunk
        return payload

    def _find_vc(self, s, rc4_in, timeout=10.0):
        """
        The peer sent ``Yb + PadB`` and PadB length is unknown.  Buffer bytes
        and try every possible PadB length until the decrypted 8-byte VC
        matches.  Validate the next header fields to avoid false VC matches.
        Returns (padb_length, buffered_encrypted_bytes).
        """
        buf = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(buf) >= 8 + self.MAX_PAD + 14:
                # Enough data to evaluate every possible PadB length.
                pass
            chunk = self._recv_some(s, timeout=0.5)
            if chunk:
                buf += chunk

            max_skip = min(self.MAX_PAD, max(0, len(buf) - 8))
            for skip in range(max_skip + 1):
                if len(buf) < skip + 14:
                    continue
                probe = rc4_in.clone()
                decrypted = probe.crypt(buf[skip:skip + 14])
                if decrypted[:8] != self.VC:
                    continue
                crypto_select = int.from_bytes(decrypted[8:12], "big")
                pad_d_len = int.from_bytes(decrypted[12:14], "big")
                # Unknown bits are reserved for future versions and must be
                # ignored; only the low two bits select the payload method.
                if (crypto_select & 0x03) not in (0x01, 0x02):
                    continue
                if pad_d_len > self.MAX_PAD * 4:
                    continue
                return skip, buf[skip:]

            if len(buf) >= 8 + self.MAX_PAD + 14 and not chunk:
                break

        raise RuntimeError("MSE VC not found (PadB synchronization failed)")

    def encrypted_handshake(self, s, info_hash):
        try:
            s.settimeout(10)
            # === 1) A -> B: Ya + PadA ===
            private_key = self._dh_private()
            ya = self._dh_public(private_key)
            # libtorrent and several other clients read the first 96 + 8
            # bytes before deciding whether this is an MSE handshake.  Keep
            # PadA non-trivial so they do not wait for more data forever.
            pad_a = os.urandom(random.randint(8, self.MAX_PAD))
            s.sendall(ya.to_bytes(self.KEY_SIZE, "big") + pad_a)

            # === 2) B -> A: Yb (+ PadB remains in the socket) ===
            yb_bytes = self.recv_exactly(s, self.KEY_SIZE)
            if not yb_bytes:
                raise RuntimeError("Failed to receive Yb")
            yb = int.from_bytes(yb_bytes, "big")
            shared = self._dh_shared(private_key, yb)

            # === 3) A -> B: req1 + (req2 xor req3) ===
            req1 = self._mse_hash(b"req1", shared)
            req2 = self._mse_hash(b"req2", info_hash)
            req3 = self._mse_hash(b"req3", shared)
            req2_xor_req3 = bytes(a ^ b for a, b in zip(req2, req3))
            s.sendall(req1 + req2_xor_req3)

            # Derive RC4 keys.  S must be padded to 96 bytes (BEP-8).
            key_a = self._mse_hash(b"keyA", shared, info_hash)
            key_b = self._mse_hash(b"keyB", shared, info_hash)
            rc4_out = RC4State(key_a)
            rc4_in = RC4State(key_b)
            rc4_out.discard(1024)
            rc4_in.discard(1024)

            # === 4) A -> B: ENCRYPT(VC, crypto_provide, PadC, IA) ===
            crypto_provide = struct.pack(">I", 0x03)  # RC4 or plaintext
            pad_c = os.urandom(random.randint(0, self.MAX_PAD))
            protocol_name = b"BitTorrent protocol"
            reserved_bytes = b"\x00" * 8
            ia = bytes([19]) + protocol_name + reserved_bytes + info_hash + self.peer_id

            message = (
                self.VC
                + crypto_provide
                + struct.pack(">H", len(pad_c))
                + pad_c
                + struct.pack(">H", len(ia))
                + ia
            )
            s.sendall(rc4_out.crypt(message))

            # === 5) B -> A: ENCRYPT(VC, crypto_select, PadD, IB) ===
            # PadB is unencrypted and its length is unknown; search for VC.
            padb_len, encrypted = self._find_vc(s, rc4_in)
            if getattr(config, "LOG_MSE_ERRORS", True):
                self.console.log(f"[cyan]MSE: synchronized after PadB={padb_len} bytes[/]")

            # Only the VC/crypto_select/len(PadD) header is encrypted with the
            # handshake keys.  The payload that follows uses ENCRYPT2: RC4 for
            # method 2, plaintext for method 1.  Decrypting a plaintext payload
            # as RC4 produced a spurious "info_hash in IB does not match" and
            # rejected otherwise valid peers.
            header = rc4_in.crypt(encrypted[:14])
            header = self._mse_read_more(s, rc4_in, header, 14)

            if header[:8] != self.VC:
                raise RuntimeError("VC mismatch after decrypt")
            crypto_select = int.from_bytes(header[8:12], "big")
            pad_d_len = int.from_bytes(header[12:14], "big")
            method = crypto_select & 0x03

            max_pad_d = self.MAX_PAD * 4
            if pad_d_len > max_pad_d:
                self.console.log(
                    f"[yellow]PadD={pad_d_len} > {max_pad_d}; falling back to plain[/]"
                )
                return None
            if method not in (0x01, 0x02):
                raise RuntimeError(f"No supported encryption method: 0x{crypto_select:08x}")

            # IB is the peer's BitTorrent handshake.  It is not length-prefixed:
            # the first byte is 19, then "BitTorrent protocol" and 48 more bytes.
            payload = encrypted[14:]
            if method == 0x02:
                payload = rc4_in.crypt(payload)
                payload = self._mse_read_more(
                    s, rc4_in, payload, pad_d_len + self.BT_HANDSHAKE_LEN
                )
            else:
                payload = self._mse_read_more_raw(
                    s, payload, pad_d_len + self.BT_HANDSHAKE_LEN
                )

            ib = payload[pad_d_len:pad_d_len + self.BT_HANDSHAKE_LEN]
            leftover = payload[pad_d_len + self.BT_HANDSHAKE_LEN:]

            if len(ib) < 48 or ib[28:48] != info_hash:
                raise RuntimeError("info_hash in IB does not match")

            if method == 0x01:
                rc4_in = None
                rc4_out = None

            self._inc_stat("mse_ok")
            if getattr(config, "LOG_MSE_ERRORS", True):
                self.console.log("[green]MSE handshake completed successfully[/]")
            return {
                "rc4_in": rc4_in,
                "rc4_out": rc4_out,
                "initial_bt_handshake": message,
                "peer_bt_handshake": ib,
                "leftover": leftover,
                "fallback_used": False,
            }

        except Exception as e:
            self._inc_stat("mse_fail")
            if getattr(config, "LOG_MSE_ERRORS", True):
                self.console.log(f"[red]Error during encrypted handshake: {e}[/]")
            return None
