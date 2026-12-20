"""Unit tests for the pure-Python pieces (no network)."""

import hashlib
import os
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import bencodepy  # noqa: E402
import config  # noqa: E402
from handshakehandler import RC4State  # noqa: E402
from rich.console import Console  # noqa: E402
from storage import TorrentStorage, parse_torrent  # noqa: E402
from streaming import parse_range  # noqa: E402
from torrenthandler import BLOCK_SIZE, PieceManager, TorrentHandler  # noqa: E402
from trackerclient import parse_peers  # noqa: E402


class FakeSocket:
    def __init__(self, chunks):
        self._buf = b"".join(chunks)

    def settimeout(self, _timeout):
        return None

    def sendall(self, _data):
        return None

    def recv(self, n):
        if not self._buf:
            return b""
        out = self._buf[:n]
        self._buf = self._buf[n:]
        return out



class RC4Test(unittest.TestCase):
    def test_known_vector(self):
        stream = RC4State(b"Key")
        self.assertEqual(stream.crypt(b"Plaintext").hex().upper(), "BBF316E8D940AF0AD3")

    def test_discard_and_clone(self):
        a = RC4State(b"secret")
        a.discard(1024)
        b = a.clone()
        self.assertEqual(a.crypt(b"hello"), b.crypt(b"hello"))
        self.assertEqual(a.crypt(b"world"), b.crypt(b"world"))


class HandshakeTest(unittest.TestCase):
    def _make_handler(self):
        handler = TorrentHandler.__new__(TorrentHandler)
        handler.console = Console()
        handler.peer_id = b"-PC0001-123456789012"
        handler.stats = {"mse_ok": 0, "mse_fail": 0, "plain_ok": 0, "plain_fail": 0}
        handler.stats_lock = None
        return handler

    def test_dh_shared_secret_matches(self):
        handler = self._make_handler()
        alice = handler._dh_private()
        bob = handler._dh_private()
        pa = handler._dh_public(alice)
        pb = handler._dh_public(bob)
        self.assertEqual(handler._dh_shared(alice, pb), handler._dh_shared(bob, pa))
        self.assertEqual(len(handler._dh_shared(alice, pb)), 96)

    def _build_mse_response(self, handler, info_hash, peer_private, crypto_select, pad_d, ib, extra=b""):
        # Mirror the client's fixed private key by setting it before call.
        # Compute shared secret and keys from the peer's perspective.
        # peer_private is the responder's private key (Yb side).
        # The client private key will be patched to a known value.
        client_private = 123456789
        ya = handler._dh_public(client_private)
        yb = handler._dh_public(peer_private)
        shared = handler._dh_shared(peer_private, ya)

        req1 = handler._mse_hash(b"req1", shared)
        req2 = handler._mse_hash(b"req2", info_hash)
        req3 = handler._mse_hash(b"req3", shared)
        req2_xor_req3 = bytes(a ^ b for a, b in zip(req2, req3))

        key_a = handler._mse_hash(b"keyA", shared, info_hash)  # client->peer
        key_b = handler._mse_hash(b"keyB", shared, info_hash)  # peer->client
        rc4_peer_out = RC4State(key_b)  # encrypts peer->client
        rc4_peer_in = RC4State(key_a)   # would decrypt client->peer (unused here)
        rc4_peer_out.discard(1024)
        rc4_peer_in.discard(1024)

        pad_b = b"P" * 16
        header = handler.VC + struct.pack(">I", crypto_select) + struct.pack(">H", len(pad_d)) + pad_d
        payload = ib + extra
        if crypto_select & 0x02:
            encrypted = rc4_peer_out.crypt(header) + rc4_peer_out.crypt(payload)
        else:
            encrypted = rc4_peer_out.crypt(header) + payload

        # Socket stream seen by client: Yb + PadB + encrypted...
        stream = yb.to_bytes(handler.KEY_SIZE, "big") + pad_b + encrypted
        return client_private, stream

    def test_encrypted_handshake_accepts_plaintext_payload_selection(self):
        handler = self._make_handler()
        info_hash = b"1" * 20
        ib = bytes([19]) + b"BitTorrent protocol" + (b"\x00" * 8) + info_hash + (b"P" * 20)
        client_private, stream = self._build_mse_response(
            handler, info_hash, peer_private=987654321, crypto_select=0x01, pad_d=b"xx", ib=ib, extra=b"\x15extra"
        )
        handler._dh_private = lambda: client_private
        sock = FakeSocket([stream])
        result = handler.encrypted_handshake(sock, info_hash)
        self.assertIsNotNone(result)
        self.assertIsNone(result["rc4_in"])
        self.assertIsNone(result["rc4_out"])
        self.assertEqual(result["peer_bt_handshake"], ib)
        self.assertEqual(result["leftover"], b"\x15extra")

    def test_encrypted_handshake_accepts_rc4_payload_selection(self):
        handler = self._make_handler()
        info_hash = b"2" * 20
        ib = bytes([19]) + b"BitTorrent protocol" + (b"\x00" * 8) + info_hash + (b"Q" * 20)
        client_private, stream = self._build_mse_response(
            handler, info_hash, peer_private=22222222, crypto_select=0x02, pad_d=b"abcd", ib=ib, extra=b"tail"
        )
        handler._dh_private = lambda: client_private
        sock = FakeSocket([stream])
        result = handler.encrypted_handshake(sock, info_hash)
        self.assertIsNotNone(result)
        self.assertIsNotNone(result["rc4_in"])
        self.assertIsNotNone(result["rc4_out"])
        self.assertEqual(result["peer_bt_handshake"], ib)
        self.assertEqual(result["leftover"], b"tail")


class ParseRangeTest(unittest.TestCase):
    def test_open_ended(self):
        self.assertEqual(parse_range("bytes=100-", 1000), (100, 999))

    def test_closed(self):
        self.assertEqual(parse_range("bytes=10-19", 1000), (10, 19))

    def test_suffix(self):
        self.assertEqual(parse_range("bytes=-100", 1000), (900, 999))

    def test_clamp(self):
        self.assertEqual(parse_range("bytes=990-5000", 1000), (990, 999))

    def test_invalid(self):
        self.assertIsNone(parse_range(None, 1000))
        self.assertIsNone(parse_range("items=0-5", 1000))
        self.assertIsNone(parse_range("bytes=1000-", 1000))
        self.assertIsNone(parse_range("bytes=9-5", 1000))
        self.assertIsNone(parse_range("bytes=abc-def", 1000))


class PiecePickerTest(unittest.TestCase):
    def make(self, pieces=10, piece_length=1000):
        total = pieces * piece_length
        return PieceManager(pieces, piece_length, total, b"\x00" * (pieces * 20))

    def test_seek_orders_from_cursor(self):
        pm = self.make()
        pm.set_cursor_for_byte(5000)
        requests = pm.next_requests(set(range(10)), 3, set())
        self.assertEqual([r[0] for r in requests], [5, 6, 7])

    def test_skips_verified_and_wraps(self):
        pm = self.make()
        pm.mark_verified(5)
        pm.set_cursor_for_byte(5000)
        requests = pm.next_requests(set(range(10)), 2, set())
        self.assertEqual(requests[0][0], 6)

        pm2 = self.make()
        pm2.set_cursor_for_byte(9999)
        requests = pm2.next_requests(set(range(10)), 1, set())
        self.assertEqual(requests[0][0], 9)
        pm2.mark_verified(9)
        requests = pm2.next_requests(set(range(10)), 1, set())
        self.assertEqual(requests[0][0], 0)

    def test_requests_are_pipelined_not_duplicated(self):
        pm = self.make(pieces=4, piece_length=BLOCK_SIZE * 2)
        pm.set_cursor_for_byte(0)
        inflight = set()
        first = pm.next_requests({0}, 2, inflight)
        inflight.update((p, b) for p, b, _ in first)
        second = pm.next_requests({0}, 2, inflight)
        self.assertEqual(len(first), 2)
        self.assertNotEqual(first, second)
        self.assertTrue(all(r[0] == 0 for r in second))
        self.assertEqual({r[1] for r in first + second}, {0, BLOCK_SIZE})

    def test_piece_assembly_and_hash(self):
        payload = os.urandom(BLOCK_SIZE * 2)
        pieces = hashlib.sha1(payload).digest()
        pm = PieceManager(1, len(payload), len(payload), pieces)
        self.assertIsNone(pm.add_block(0, 0, payload[:BLOCK_SIZE]))
        complete = pm.add_block(0, BLOCK_SIZE, payload[BLOCK_SIZE:])
        self.assertEqual(complete, payload)
        self.assertEqual(hashlib.sha1(complete).digest(), pm.piece_hash(0))
        pm.mark_verified(0)
        self.assertTrue(pm.is_complete())

    def test_last_piece_size(self):
        pm = PieceManager(3, 1000, 2100, b"\x00" * 60)
        self.assertEqual([pm.piece_size(i) for i in range(3)], [1000, 1000, 100])
        self.assertEqual(pm.block_count(2), 1)


def make_torrent(directory, data, piece_length=4):
    pieces = b"".join(
        hashlib.sha1(data[i:i + piece_length]).digest()
        for i in range(0, len(data), piece_length)
    )
    info = {
        b"name": b"payload.bin",
        b"piece length": piece_length,
        b"length": len(data),
        b"pieces": pieces,
    }
    torrent = {
        b"announce": b"http://127.0.0.1:6969/announce",
        b"info": info,
    }
    path = os.path.join(directory, "payload.torrent")
    with open(path, "wb") as f:
        f.write(bencodepy.encode(torrent))
    return path, hashlib.sha1(bencodepy.encode(info)).digest()


class StorageTest(unittest.TestCase):
    def test_parse_torrent_and_storage_roundtrip(self):
        data = b"0123456789"
        with tempfile.TemporaryDirectory() as tmp:
            path, info_hash = make_torrent(tmp, data)
            info = parse_torrent(path)
            self.assertEqual(info["info_hash"], info_hash)
            self.assertEqual(info["name"], "payload.bin")
            self.assertEqual(info["length"], len(data))
            self.assertEqual(info["trackers"], ["http://127.0.0.1:6969/announce"])

            storage = TorrentStorage(info, os.path.join(tmp, "downloads"))
            file = info["files"][0]
            self.assertEqual(
                file["full_path"],
                os.path.join(storage.directory, "payload.bin"),
            )
            self.assertEqual(os.path.getsize(file["full_path"]), len(data))

            for index in range(3):
                start = index * 4
                storage.write_piece(index, 4, data[start:start + 4])
            self.assertEqual(storage.read_global_range(0, len(data)), data)

            self.assertIsNone(storage.load_progress(3))
            storage.save_progress([0, 2])
            self.assertEqual(storage.load_progress(3), {0, 2})


class TorrentHandlerContractTest(unittest.TestCase):
    def test_public_reexports(self):
        from peerconnection import PeerConnection
        from piecemanager import PieceManager as LowerPieceManager

        self.assertIs(PieceManager, LowerPieceManager)
        self.assertEqual(BLOCK_SIZE, 2 ** 14)
        self.assertTrue(PeerConnection)

    def test_status_progress_and_read_ranges(self):
        data = b"abcdefghijkl"
        with tempfile.TemporaryDirectory() as tmp:
            path, info_hash = make_torrent(tmp, data)
            with patch.object(config, "DOWNLOAD_PATH", os.path.join(tmp, "downloads")):
                handler = TorrentHandler(path, console=Console())
                try:
                    self.assertEqual(handler.info_hash, info_hash)
                    self.assertEqual(handler.total_pieces, 3)
                    for index in range(3):
                        start = index * 4
                        handler.write_piece(index, data[start:start + 4])
                        handler.pm.mark_verified(index)

                    self.assertEqual(handler.read_global_range(0, len(data)), data)
                    self.assertEqual(
                        handler.read_file_range(0, 0, len(data)), data
                    )
                    handler.save_progress()
                    self.assertTrue(os.path.exists(handler.progress_file))

                    table = handler.status_table()
                    self.assertEqual(len(table.columns), 6)
                    self.assertEqual(table.row_count, 1)
                finally:
                    handler.stop()


class TrackerParsingTest(unittest.TestCase):
    def test_compact_peers(self):
        blob = b"\x01\x02\x03\x04" + (6881).to_bytes(2, "big")
        self.assertEqual(parse_peers(blob), [("1.2.3.4", 6881)])

    def test_dictionary_peers(self):
        field = [{b"ip": b"5.6.7.8", b"port": 51413}]
        self.assertEqual(parse_peers(field), [("5.6.7.8", 51413)])

    def test_invalid_peers(self):
        self.assertEqual(parse_peers(None), [])
        self.assertEqual(parse_peers(b"\x01\x02"), [])


class _FakeTracker:
    interval = 1800.0

    def __init__(self):
        self.calls = []

    def announce(self, trackers, **kwargs):
        self.calls.append((trackers, kwargs))
        return [("127.0.0.1", 6881)]


class _FakePeer:
    def __init__(self, key):
        self.key = key
        self.alive = True

    def close(self):
        self.alive = False


class AnnounceTest(unittest.TestCase):
    def test_numwant_increases_when_peer_starved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _ = make_torrent(tmp, b"data")
            with patch.object(config, "DOWNLOAD_PATH", os.path.join(tmp, "downloads")):
                handler = TorrentHandler(path, console=Console())
                try:
                    tracker = _FakeTracker()
                    handler._trackers = tracker

                    self.assertEqual(handler.announce(), [("127.0.0.1", 6881)])
                    self.assertEqual(tracker.calls[-1][1]["numwant"], 100)
                    self.assertEqual(tracker.calls[-1][1]["event"], "started")

                    for i in range(3):
                        peer = _FakePeer((f"10.0.0.{i}", 6881))
                        handler.peers[peer.key] = peer
                    handler.announce(event=None)
                    self.assertEqual(tracker.calls[-1][1]["numwant"], 80)
                    self.assertNotIn("event", tracker.calls[-1][1])
                finally:
                    handler.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
