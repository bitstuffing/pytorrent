"""Minimal uTP (BEP-29) packet and connection primitives.

This module provides a real uTP packet codec, connection state machine, and a
UDP-based socket-like channel that can carry BitTorrent peer wire messages.
It is intentionally conservative: it implements the core BEP-29 behaviors
(header format, connection setup, data/state/fin/reset packets, selective ACK,
retransmit timeout, and LEDBAT-style window control) without claiming to be a
drop-in replacement for a battle-tested transport stack.
"""

from __future__ import annotations

import random
import socket
import struct
import threading
import time
from collections import deque

# Packet types (BEP-29)
ST_DATA = 0
ST_FIN = 1
ST_STATE = 2
ST_RESET = 3
ST_SYN = 4

TYPE_NAMES = {
    ST_DATA: "ST_DATA",
    ST_FIN: "ST_FIN",
    ST_STATE: "ST_STATE",
    ST_RESET: "ST_RESET",
    ST_SYN: "ST_SYN",
}

# Header: type(4)/ver(4), extension, connection_id, ts_us, ts_diff_us,
# wnd_size, seq_nr, ack_nr
HEADER_FMT = "!BBHIIIHH"
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 20
VERSION = 1

# Extension types
EXT_NONE = 0
EXT_SELECTIVE_ACK = 1

# Defaults
DEFAULT_MTU = 1400
MIN_PACKET_SIZE = 150
MAX_PACKET_SIZE = 1400
CCONTROL_TARGET_US = 100_000  # 100 ms
MAX_CWND_INCREASE_PACKETS_PER_RTT = 3000
MIN_TIMEOUT_MS = 500
INITIAL_TIMEOUT_MS = 1000
MAX_WINDOW_BYTES = 1024 * 1024


def _now_us():
    return int(time.monotonic() * 1_000_000) & 0xFFFFFFFF


def _clamp_u32(value):
    return int(value) & 0xFFFFFFFF


def _seq_lt(a, b):
    # 16-bit sequence comparison with wraparound
    return ((a - b) & 0xFFFF) > 0x8000


def _seq_le(a, b):
    return a == b or _seq_lt(a, b)


class UTPPacket:
    __slots__ = (
        "type", "version", "extension", "connection_id",
        "timestamp_us", "timestamp_diff_us", "wnd_size",
        "seq_nr", "ack_nr", "extensions", "payload",
    )

    def __init__(self, type=ST_DATA, version=VERSION, extension=0,
                 connection_id=0, timestamp_us=0, timestamp_diff_us=0,
                 wnd_size=0, seq_nr=0, ack_nr=0, extensions=None, payload=b""):
        self.type = type
        self.version = version
        self.extension = extension
        self.connection_id = connection_id
        self.timestamp_us = timestamp_us
        self.timestamp_diff_us = timestamp_diff_us
        self.wnd_size = wnd_size
        self.seq_nr = seq_nr
        self.ack_nr = ack_nr
        self.extensions = list(extensions or [])
        self.payload = bytes(payload)

    def pack(self):
        ext_type = EXT_NONE
        ext_blob = b""
        if self.extensions:
            # encode as linked list
            parts = []
            for i, (etype, edata) in enumerate(self.extensions):
                next_type = self.extensions[i + 1][0] if i + 1 < len(self.extensions) else EXT_NONE
                parts.append(struct.pack("!BB", next_type, len(edata)) + bytes(edata))
            ext_type = self.extensions[0][0]
            ext_blob = b"".join(parts)
        type_ver = ((self.type & 0x0F) << 4) | (self.version & 0x0F)
        header = struct.pack(
            "!BBHIIIHH",
            type_ver,
            ext_type,
            self.connection_id & 0xFFFF,
            _clamp_u32(self.timestamp_us),
            _clamp_u32(self.timestamp_diff_us),
            int(self.wnd_size) & 0xFFFFFFFF,
            self.seq_nr & 0xFFFF,
            self.ack_nr & 0xFFFF,
        )
        return header + ext_blob + self.payload

    @classmethod
    def unpack(cls, data):
        if len(data) < HEADER_LEN:
            raise ValueError("uTP packet too short")
        type_ver, ext_type, conn_id, ts_us, ts_diff, wnd, seq_nr, ack_nr = struct.unpack(
            "!BBHIIIHH", data[:HEADER_LEN]
        )
        pkt_type = (type_ver >> 4) & 0x0F
        version = type_ver & 0x0F
        offset = HEADER_LEN
        extensions = []
        next_ext = ext_type
        # Parse extension chain (defensive limit).
        for _ in range(8):
            if next_ext == EXT_NONE:
                break
            if len(data) < offset + 2:
                raise ValueError("truncated uTP extension")
            next_next, elen = struct.unpack("!BB", data[offset:offset + 2])
            offset += 2
            if len(data) < offset + elen:
                raise ValueError("truncated uTP extension payload")
            extensions.append((next_ext, data[offset:offset + elen]))
            offset += elen
            next_ext = next_next
        payload = data[offset:]
        pkt = cls(
            type=pkt_type,
            version=version,
            extension=ext_type,
            connection_id=conn_id,
            timestamp_us=ts_us,
            timestamp_diff_us=ts_diff,
            wnd_size=wnd,
            seq_nr=seq_nr,
            ack_nr=ack_nr,
            extensions=extensions,
            payload=payload,
        )
        return pkt


def encode_selective_ack(acked_offsets):
    """Encode selective ACK bitmask for ack_nr+2 .. ack_nr+2+n.

    ``acked_offsets`` is an iterable of positive integer offsets from ack_nr
    where offset 2 means ack_nr+2.
    """
    if not acked_offsets:
        return b""
    max_off = max(acked_offsets)
    # bitmask covers offsets starting at 2
    size_bits = max_off - 1  # offset 2 => bit 0
    size_bytes = ((size_bits + 7) // 8)
    size_bytes = max(4, ((size_bytes + 3) // 4) * 4)
    mask = bytearray(size_bytes)
    for off in acked_offsets:
        if off < 2:
            continue
        bit_index = off - 2
        byte_index = bit_index // 8
        bit_in_byte = bit_index % 8
        if byte_index < len(mask):
            # reverse bit order within byte as per BEP-29
            mask[byte_index] |= 1 << bit_in_byte
    return bytes(mask)


def decode_selective_ack(mask, ack_nr):
    """Return a set of sequence numbers acked by the selective ACK mask."""
    acked = set()
    for byte_index, value in enumerate(mask):
        for bit in range(8):
            if value & (1 << bit):
                offset = byte_index * 8 + bit + 2
                acked.add((ack_nr + offset) & 0xFFFF)
    return acked


class UTPConnection:
    """A small uTP connection state machine over an existing UDP socket."""

    STATE_NEW = "new"
    STATE_SYN_SENT = "syn_sent"
    STATE_SYN_RECV = "syn_recv"
    STATE_CONNECTED = "connected"
    STATE_FIN_SENT = "fin_sent"
    STATE_CLOSED = "closed"

    def __init__(self, sock, peer, conn_id_recv=None, conn_id_send=None):
        self.sock = sock
        self.peer = peer
        self.conn_id_recv = (random.randint(0, 0xFFFF)
                             if conn_id_recv is None else conn_id_recv)
        self.conn_id_send = ((self.conn_id_recv + 1) & 0xFFFF
                             if conn_id_send is None else conn_id_send)
        self.state = self.STATE_NEW
        self.seq_nr = 1
        self.ack_nr = 0
        self.reply_micro = 0
        self.wnd_size = 0
        self.max_window = 1000
        self.cur_window = 0
        self.rtt = 1000.0
        self.rtt_var = 0.0
        self.timeout_ms = INITIAL_TIMEOUT_MS
        self.base_delay = None
        self.base_delay_ts = 0.0
        self.last_recv = time.monotonic()
        self.last_send = time.monotonic()
        self._recv_buf = {}  # seq_nr -> payload
        self._inflight = {}  # seq_nr -> (packet_bytes, sent_at, payload)
        self._read_queue = deque()
        self._incoming_packets = deque()
        self.use_queue = False
        self._lock = threading.Lock()
        self._closed = False
        self.eof_seq = None
        # Fast-retransmit / duplicate-ACK tracking (BEP-29 section 5.7).
        self.last_ack_nr = self.ack_nr
        self.dup_ack_count = 0
        # Sequence numbers already retransmitted.  RTT samples are only taken
        # for original transmissions, not for retransmitted packets.
        self._retransmitted = set()
        self._fast_retransmitted = set()  # fast retransmit at most once per seq
        self._listener = None  # set when a UTPListener owns this connection

    def is_closed(self):
        """Return True once the connection has been closed or reset."""
        return self._closed or self.state == self.STATE_CLOSED

    def _make_packet(self, pkt_type, payload=b"", seq_nr=None, ack_nr=None):
        if seq_nr is None:
            seq_nr = self.seq_nr
        if ack_nr is None:
            ack_nr = self.ack_nr
        pkt = UTPPacket(
            type=pkt_type,
            version=VERSION,
            connection_id=self.conn_id_send if pkt_type != ST_SYN else self.conn_id_recv,
            timestamp_us=_now_us(),
            timestamp_diff_us=_clamp_u32(self.reply_micro),
            wnd_size=max(0, 65535),
            seq_nr=seq_nr & 0xFFFF,
            ack_nr=ack_nr & 0xFFFF,
            payload=payload,
        )
        return pkt

    def _send_packet(self, pkt, track=True):
        data = pkt.pack()
        self.sock.sendto(data, self.peer)
        self.last_send = time.monotonic()
        if track and pkt.type in (ST_DATA, ST_SYN, ST_FIN):
            self._inflight[pkt.seq_nr] = (data, time.monotonic(), pkt.payload)
            self.cur_window += len(pkt.payload)
        return data

    def connect(self, timeout=5.0):
        with self._lock:
            self.state = self.STATE_SYN_SENT
            # BEP-29: initiating sequence number is 1.
            self.seq_nr = 1
            syn = self._make_packet(ST_SYN, seq_nr=1)
            self.seq_nr = 2
            self._send_packet(syn)
        deadline = time.monotonic() + timeout
        syn_rto = max(0.2, min(self.timeout_ms / 1000.0, 1.0))
        next_syn = time.monotonic() + syn_rto
        while time.monotonic() < deadline:
            remaining = max(0.0, min(0.1, deadline - time.monotonic()))
            pkt = self._recv_packet(timeout=remaining)
            now = time.monotonic()
            if pkt is None:
                # Drive retransmits / window decay and retry SYN if needed.
                self._tick()
                if (self.state == self.STATE_SYN_SENT and 1 in self._inflight
                        and now >= next_syn and now < deadline):
                    try:
                        self.sock.sendto(self._inflight[1][0], self.peer)
                    except OSError:
                        pass
                    self._inflight[1] = (self._inflight[1][0], now, self._inflight[1][2])
                    self._retransmitted.add(1)
                    self.last_send = now
                    syn_rto = min(syn_rto * 2, 2.0)
                    next_syn = now + syn_rto
                continue
            if pkt.type == ST_STATE and self.state == self.STATE_SYN_SENT:
                with self._lock:
                    self.ack_nr = pkt.seq_nr
                    self.state = self.STATE_CONNECTED
                    # The SYN was acked; clear it from inflight.
                    self._inflight.pop(1, None)
                    self.cur_window = 0
                    self.last_ack_nr = pkt.ack_nr
                return True
            if pkt.type == ST_RESET:
                self.state = self.STATE_CLOSED
                self._closed = True
                self._inflight.clear()
                self.cur_window = 0
                return False
            # Other packets during handshake: let _tick() handle timers.
            self._tick()
        return False

    def _handle_packet(self, pkt):
        self.last_recv = time.monotonic()
        self.wnd_size = pkt.wnd_size
        now = _now_us()
        self.reply_micro = (now - pkt.timestamp_us) & 0xFFFFFFFF
        self._update_delay(pkt.timestamp_diff_us)
        if pkt.type == ST_STATE:
            self._handle_ack(pkt)
        elif pkt.type == ST_DATA:
            self._handle_data(pkt)
        elif pkt.type == ST_FIN:
            self.eof_seq = pkt.seq_nr
            self._handle_data(pkt)
        elif pkt.type == ST_RESET:
            self.state = self.STATE_CLOSED
            self._closed = True
        return pkt

    def _recv_packet(self, timeout=0.5):
        # Prefer queued packets (listener mode).
        if self._incoming_packets:
            pkt = self._incoming_packets.popleft()
            return self._handle_packet(pkt)
        if self.use_queue:
            deadline = time.monotonic() + max(0.0, timeout)
            while time.monotonic() < deadline:
                if self._incoming_packets:
                    pkt = self._incoming_packets.popleft()
                    return self._handle_packet(pkt)
                time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))
            return None
        self.sock.settimeout(timeout)
        try:
            data, addr = self.sock.recvfrom(65535)
        except (socket.timeout, OSError):
            return None
        if addr != self.peer:
            # not ours; drop (listener should demux in real use)
            return None
        try:
            pkt = UTPPacket.unpack(data)
        except Exception:
            return None
        return self._handle_packet(pkt)

    def _update_delay(self, ts_diff_us):
        # ts_diff_us is the peer's measured one-way delay sample echo.
        if ts_diff_us == 0:
            return
        # treat as our_delay sample in microseconds
        now = time.monotonic()
        if self.base_delay is None or (now - self.base_delay_ts) > 120:
            self.base_delay = ts_diff_us
            self.base_delay_ts = now
        else:
            self.base_delay = min(self.base_delay, ts_diff_us)
        our_delay = max(0, ts_diff_us - (self.base_delay or 0))
        off_target = CCONTROL_TARGET_US - our_delay
        delay_factor = off_target / float(CCONTROL_TARGET_US)
        window_factor = min(1.0, max(0.0, (self.max_window - self.cur_window) / max(1, self.max_window)))
        scaled_gain = MAX_CWND_INCREASE_PACKETS_PER_RTT * delay_factor * window_factor
        self.max_window = max(MIN_PACKET_SIZE, min(MAX_WINDOW_BYTES, int(self.max_window + scaled_gain)))

    def _handle_ack(self, pkt):
        ack_nr = pkt.ack_nr
        # remove acked inflight packets up to ack_nr
        to_remove = []
        for seq, (data, sent_at, payload) in list(self._inflight.items()):
            if not _seq_lt(ack_nr, seq):
                to_remove.append(seq)
                # RTT sample only for packets that were not retransmitted.
                if seq not in self._retransmitted:
                    rtt = (time.monotonic() - sent_at) * 1000.0
                    if rtt >= 0:
                        delta = self.rtt - rtt
                        self.rtt_var += (abs(delta) - self.rtt_var) / 4.0
                        self.rtt += (rtt - self.rtt) / 8.0
                        self.timeout_ms = max(MIN_TIMEOUT_MS, int(self.rtt + self.rtt_var * 4))
        for seq in to_remove:
            entry = self._inflight.pop(seq, None)
            if entry:
                self.cur_window = max(0, self.cur_window - len(entry[2]))
            self._retransmitted.discard(seq)
            self._fast_retransmitted.discard(seq)

        # selective ack
        sack_acked = set()
        for ext_type, ext_data in pkt.extensions:
            if ext_type == EXT_SELECTIVE_ACK:
                for seq in decode_selective_ack(ext_data, ack_nr):
                    sack_acked.add(seq)
                    entry = self._inflight.pop(seq, None)
                    if entry:
                        self.cur_window = max(0, self.cur_window - len(entry[2]))
                    self._retransmitted.discard(seq)
                    self._fast_retransmitted.discard(seq)

        # Duplicate ACK / fast retransmit (BEP-29 section 5.7).
        # "3 duplicate acks" means 3 ACK packets that do not advance ack_nr.
        if ack_nr == self.last_ack_nr and not to_remove:
            self.dup_ack_count += 1
        elif _seq_lt(self.last_ack_nr, ack_nr):
            self.last_ack_nr = ack_nr
            self.dup_ack_count = 0
        else:
            # out-of-order/old ack that didn't advance; don't churn counters
            pass

        # Fast retransmit when 3+ duplicate acks seen, or when selective ACK
        # indicates 3+ packets acked past an unacked seq (the missing one).
        if self.dup_ack_count >= 3 or len(sack_acked) >= 3:
            missing = (ack_nr + 1) & 0xFFFF
            if missing in self._inflight and missing not in self._fast_retransmitted:
                data, _sent_at, payload = self._inflight[missing]
                try:
                    self.sock.sendto(data, self.peer)
                    self._inflight[missing] = (data, time.monotonic(), payload)
                    self._retransmitted.add(missing)
                    self._fast_retransmitted.add(missing)
                    self.last_send = time.monotonic()
                except OSError:
                    pass

    def _handle_data(self, pkt):
        if _seq_lt(self.ack_nr, pkt.seq_nr):
            if ((pkt.seq_nr - (self.ack_nr + 1)) & 0xFFFF) == 0:
                self.ack_nr = pkt.seq_nr
                if pkt.payload:
                    self._read_queue.append(pkt.payload)
                while True:
                    nxt = (self.ack_nr + 1) & 0xFFFF
                    if nxt in self._recv_buf:
                        payload = self._recv_buf.pop(nxt)
                        self.ack_nr = nxt
                        if payload:
                            self._read_queue.append(payload)
                        continue
                    break
            else:
                self._recv_buf.setdefault(pkt.seq_nr, pkt.payload)

        # Build a selective ACK when out-of-order packets were buffered.
        extensions = []
        if self._recv_buf:
            offsets = []
            for seq in self._recv_buf:
                offset = (seq - self.ack_nr) & 0xFFFF
                if offset >= 2 and offset <= 256:
                    offsets.append(offset)
            if offsets:
                mask = encode_selective_ack(offsets)
                if mask:
                    extensions = [(EXT_SELECTIVE_ACK, mask)]
        ack = self._make_packet(ST_STATE)
        ack.extensions = extensions
        self._send_packet(ack, track=False)

    def send(self, data, timeout=10.0):
        if self.state != self.STATE_CONNECTED:
            raise RuntimeError("uTP connection is not connected")
        view = memoryview(data)
        offset = 0
        deadline = time.monotonic() + timeout
        while offset < len(view):
            if self.is_closed():
                raise RuntimeError("uTP connection is closed")
            if time.monotonic() > deadline:
                raise socket.timeout("uTP send timeout")
            # Respect both peer-advertised window and our congestion window.
            # wnd_size==0 means the peer currently cannot accept data; we still
            # allow one probe packet when nothing is in flight (handled below).
            peer_window = int(self.wnd_size)
            allowed = min(max(int(self.max_window), MIN_PACKET_SIZE),
                          max(peer_window, MIN_PACKET_SIZE))
            available = allowed - self.cur_window
            if available <= 0:
                # Allow at least one packet when nothing is in flight, so we
                # can make progress and discover the real window.
                if self.cur_window == 0:
                    available = MIN_PACKET_SIZE
                else:
                    self._recv_packet(timeout=0.05)
                    self._tick()
                    continue
            # Adapt packet size down to MIN_PACKET_SIZE when window is small.
            packet_size = min(MAX_PACKET_SIZE, len(view) - offset, max(MIN_PACKET_SIZE, available))
            packet_size = max(MIN_PACKET_SIZE, packet_size) if (len(view) - offset) >= MIN_PACKET_SIZE else (len(view) - offset)
            if self.cur_window > 0 and self.cur_window + packet_size > allowed:
                # Try a smaller packet that fits, otherwise wait.
                fit = allowed - self.cur_window
                if fit >= MIN_PACKET_SIZE:
                    packet_size = min(packet_size, fit)
                elif self.cur_window == 0:
                    packet_size = min(packet_size, MIN_PACKET_SIZE)
                else:
                    self._recv_packet(timeout=0.05)
                    self._tick()
                    continue
            chunk = bytes(view[offset:offset + packet_size])
            pkt = self._make_packet(ST_DATA, payload=chunk, seq_nr=self.seq_nr)
            with self._lock:
                self.seq_nr = (self.seq_nr + 1) & 0xFFFF
                self._send_packet(pkt)
            offset += len(chunk)
            # Opportunistically process incoming ACKs to open the window.
            if self.cur_window >= allowed:
                self._recv_packet(timeout=0.0)
                self._tick()
        return len(data)

    def recv(self, size, timeout=10.0):
        deadline = time.monotonic() + timeout
        out = bytearray()
        while len(out) < size:
            if self._read_queue:
                chunk = self._read_queue.popleft()
                need = size - len(out)
                out += chunk[:need]
                if len(chunk) > need:
                    self._read_queue.appendleft(chunk[need:])
                continue
            if out:
                break
            if self._closed or self.state == self.STATE_CLOSED:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            pkt = self._recv_packet(timeout=min(0.5, remaining))
            self._tick()
            if pkt is None:
                continue
        return bytes(out)

    def _tick(self):
        now = time.monotonic()
        timed_out = []
        for seq, (data, sent_at, payload) in list(self._inflight.items()):
            if (now - sent_at) * 1000.0 >= self.timeout_ms:
                timed_out.append((seq, data, payload))
        if not timed_out:
            return
        # Timeout: reset packet pacing by shrinking max_window and backing off.
        self.max_window = max(MIN_PACKET_SIZE, self.max_window // 2)
        self.timeout_ms = min(60000, max(MIN_TIMEOUT_MS, self.timeout_ms * 2))
        # Only retransmit packets that actually timed out.  Do not sample RTT
        # for retransmitted packets (Karn's algorithm).
        for seq, data, payload in timed_out:
            # Packet may have been acked/removed while we built the list.
            if seq not in self._inflight:
                continue
            try:
                self.sock.sendto(data, self.peer)
            except OSError:
                pass
            self._inflight[seq] = (data, now, payload)
            self._retransmitted.add(seq)
            self.last_send = now

    def close(self, timeout=1.0):
        if self.state in (self.STATE_CLOSED,):
            self._closed = True
            self._unregister_listener()
            return
        if self.state == self.STATE_NEW:
            self.state = self.STATE_CLOSED
            self._closed = True
            self._unregister_listener()
            return
        fin_seq = None
        try:
            pkt = self._make_packet(ST_FIN, seq_nr=self.seq_nr)
            with self._lock:
                fin_seq = self.seq_nr
                self.seq_nr = (self.seq_nr + 1) & 0xFFFF
                self._send_packet(pkt)
            self.state = self.STATE_FIN_SENT
        except Exception:
            # Best effort: still mark closed below.
            fin_seq = None

        # Wait briefly for FIN to be acked / peer EOF to drain (best effort).
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            # If our FIN was acked (no longer inflight) or peer reset/closed,
            # we can stop waiting.
            fin_acked = fin_seq is None or fin_seq not in self._inflight
            if fin_acked and not self._inflight:
                # Give a tiny chance to drain an incoming FIN/EOF.
                pass
            if self.is_closed() and fin_acked:
                break
            if fin_acked and (self.eof_seq is not None or not self._read_queue):
                # Either we've seen peer EOF or there's nothing pending to drain.
                # Wait a small moment for late packets, then exit.
                if self.eof_seq is not None or (time.monotonic() + 0.05 >= deadline):
                    break
            pkt = self._recv_packet(timeout=0.05)
            self._tick()
            if pkt is None and fin_acked and self.eof_seq is not None:
                break
            if pkt is not None and pkt.type == ST_RESET:
                break
        self.state = self.STATE_CLOSED
        self._closed = True
        self._unregister_listener()

    def _unregister_listener(self):
        listener = getattr(self, "_listener", None)
        if listener is None:
            return
        try:
            listener.unregister(self)
        except Exception:
            pass

class UTPSocketAdapter:
    """Blocking socket-like adapter around UTPConnection."""

    def __init__(self, conn, timeout=10.0):
        self.conn = conn
        self._timeout = timeout
        self._closed = False

    def settimeout(self, timeout):
        self._timeout = timeout

    def sendall(self, data):
        self.conn.send(data, timeout=self._timeout or 10.0)

    def recv(self, n):
        return self.conn.recv(n, timeout=self._timeout or 10.0)

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.conn.close()
        except Exception:
            pass

    def getpeername(self):
        return self.conn.peer


class UTPListener:
    """Minimal UDP listener that demultiplexes uTP packets to connections."""

    def __init__(self, host='0.0.0.0', port=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(1.0)
        self.port = self.sock.getsockname()[1]
        self.connections = {}
        self.incoming = deque()
        self.lock = threading.Lock()
        self.running = False
        self.thread = None

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        self.running = False
        with self.lock:
            conns = list(self.connections.values())
            self.connections.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass
        try:
            self.sock.close()
        except Exception:
            pass

    @staticmethod
    def _key_for(conn):
        return (conn.peer[0], conn.peer[1], conn.conn_id_recv)

    def register(self, conn, incoming=False):
        # Listener-owned connections are queue-driven; the listener thread is
        # the only reader of the UDP socket.
        conn.use_queue = True
        conn.sock = self.sock
        conn._listener = self
        key = self._key_for(conn)
        with self.lock:
            self.connections[key] = conn
            if incoming:
                self.incoming.append(conn)
        return conn

    def unregister(self, conn):
        try:
            key = self._key_for(conn)
        except Exception:
            return
        with self.lock:
            if self.connections.get(key) is conn:
                self.connections.pop(key, None)

    def _loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                pkt = UTPPacket.unpack(data)
            except Exception:
                continue
            key = (addr[0], addr[1], pkt.connection_id)
            with self.lock:
                conn = self.connections.get(key)
            if conn is not None:
                if pkt.type == ST_RESET:
                    with self.lock:
                        if self.connections.get(key) is conn:
                            self.connections.pop(key, None)
                conn._incoming_packets.append(pkt)
                continue
            if pkt.type == ST_SYN:
                conn = UTPConnection(self.sock, addr,
                                     conn_id_recv=(pkt.connection_id + 1) & 0xFFFF,
                                     conn_id_send=pkt.connection_id)
                conn.state = UTPConnection.STATE_SYN_RECV
                conn.ack_nr = pkt.seq_nr
                conn.seq_nr = random.randint(1, 0xFFFF)
                state = conn._make_packet(ST_STATE)
                conn._send_packet(state, track=False)
                conn.state = UTPConnection.STATE_CONNECTED
                self.register(conn, incoming=True)
            else:
                # Unknown connection and not a SYN: send ST_RESET (best effort).
                try:
                    reset = UTPPacket(
                        type=ST_RESET,
                        version=VERSION,
                        connection_id=pkt.connection_id,
                        timestamp_us=_now_us(),
                        timestamp_diff_us=0,
                        wnd_size=0,
                        seq_nr=0,
                        ack_nr=pkt.seq_nr,
                    )
                    self.sock.sendto(reset.pack(), addr)
                except Exception:
                    pass

    def accept(self, timeout=0.0):
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                if self.incoming:
                    return UTPSocketAdapter(self.incoming.popleft())
            if timeout <= 0 or time.monotonic() >= deadline:
                return None
            time.sleep(0.05)


def utp_connect(host, port, timeout=5.0, local_port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('0.0.0.0', local_port))
    conn = UTPConnection(sock, (host, port))
    ok = conn.connect(timeout=timeout)
    if not ok:
        try:
            sock.close()
        except Exception:
            pass
        return None
    return UTPSocketAdapter(conn, timeout=timeout)
