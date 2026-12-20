"""Piece and block scheduling for the download engine.

``PieceManager`` owns verified-piece state, partial piece buffers, and the
seek-aware block picker.  It has no I/O or networking dependencies.
"""

import threading
import time

import config

BLOCK_SIZE = 2 ** 14  # 16 KiB
HOT_WINDOW = 64
STALE_REQUEST_AGE = 20.0


def monotonic():
    return time.monotonic()


class PieceManager:
    """Tracks pieces and blocks and decides which blocks to request next.

    The picker is seek-aware: ``cursor_piece`` moves when the HTTP layer
    receives a ``Range`` request, so pieces around the requested byte offset
    are downloaded before the rest of the torrent.
    """

    def __init__(self, total_pieces, piece_length, total_length, pieces_hashes,
                 settings=None, piece_window=None):
        self.total_pieces = total_pieces
        self.piece_length = piece_length
        self.total_length = total_length
        self.pieces_hashes = pieces_hashes
        self.settings = settings
        self.request_batch = max(1, int(
            self._setting("request_batch", config.REQUEST_BATCH)
        ))
        if piece_window is not None:
            self.piece_window = max(1, int(piece_window))
        else:
            self.piece_window = max(1, int(
                self._setting("piece_window", config.PIECE_WINDOW)
            ))

        self.lock = threading.Condition(threading.Lock())
        self.verified = set()
        self.buffers = {}       # piece index -> {block offset: bytes}
        self.requested = {}     # (piece, offset) -> monotonic timestamp
        self.cursor_piece = 0
        self.endgame = False
        self._window = None
        self._window_cursor = -1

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
        return default

    # -- state queries ---------------------------------------------------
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
                # Drop stale requests that are far from the new play position.
                far = self.request_batch * 8
                for key in [k for k in self.requested if abs(k[0] - piece) > far]:
                    self.requested.pop(key, None)
                self.lock.notify_all()
        return piece

    # -- state updates ---------------------------------------------------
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

    # -- geometry --------------------------------------------------------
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
        """Store a block and return the complete piece once all blocks exist."""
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

    # -- request selection -----------------------------------------------
    def _ordered_window(self):
        """Return piece indices ordered from the cursor, wrapping around once."""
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
            self.endgame = remaining <= max(8, self.request_batch * 2)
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
                        if (ts is not None and not self.endgame
                                and (t - ts) < STALE_REQUEST_AGE):
                            continue
                        length = min(BLOCK_SIZE, size - begin)
                        requests_out.append((piece, begin, length))
                        chosen.add(key)
                        self.requested[key] = t

            cursor = self.cursor_piece
            # Pass 1: hot window ahead of the cursor (streaming priority).
            scan(range(cursor, min(self.total_pieces, cursor + HOT_WINDOW)))
            # Pass 2: prefetch window ahead.
            if len(requests_out) < limit and not self.endgame:
                prefetch_end = min(
                    self.total_pieces,
                    cursor + HOT_WINDOW + self.piece_window,
                )
                scan(range(min(self.total_pieces, cursor + HOT_WINDOW),
                           prefetch_end))
            # Pass 3: fallback that wraps around the torrent.
            if len(requests_out) < limit:
                scan(self._ordered_window())
        return requests_out
