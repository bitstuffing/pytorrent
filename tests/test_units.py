"""Unit tests for the pure-Python pieces (no network)."""

import base64
import hashlib
import io
import os
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import bencodepy  # noqa: E402
import config  # noqa: E402
from handshakehandler import RC4State  # noqa: E402
from manager import TorrentManager  # noqa: E402
from ratelimiter import CompositeRateLimiter, RateLimiter  # noqa: E402
from rich.console import Console  # noqa: E402
from settings import Settings  # noqa: E402
from storage import (  # noqa: E402
    TorrentStorage,
    build_v2_piece_hashes,
    parse_torrent,
    validate_hybrid_layout,
    validate_piece_layers,
    v2_piece_hash,
)
from streaming import parse_range  # noqa: E402
from torrenthandler import (  # noqa: E402
    BLOCK_SIZE,
    PieceManager,
    TorrentHandler,
    _apply_cli_settings,
    _build_parser,
    _load_settings,
    _make_command_handler,
)
from trackerclient import parse_peers  # noqa: E402
from utp import UTPPacket, decode_selective_ack, encode_selective_ack  # noqa: E402
from ui import (  # noqa: E402
    KEY_COMMANDS,
    KEY_HELP,
    Dashboard,
    _as_bool,
    _display_pieces,
    _display_size,
    _is_fetching_metadata,
    _settings_limit_line,
    _snapshot_mode,
    _snapshot_ratio,
    _snapshot_sequential,
    _state_style,
    format_bytes,
    format_ratio,
)

try:  # magnet.py is provided by the engine worker; skip when absent.
    import magnet  # noqa: E402
except ImportError:  # pragma: no cover - depends on integration state
    magnet = None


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


def make_torrent(directory, data, piece_length=4, name="payload.bin"):
    os.makedirs(directory, exist_ok=True)
    pieces = b"".join(
        hashlib.sha1(data[i:i + piece_length]).digest()
        for i in range(0, len(data), piece_length)
    )
    info = {
        b"name": name.encode(),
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
                    if hasattr(table, "columns"):
                        self.assertEqual(len(table.columns), 6)
                        self.assertEqual(table.row_count, 1)
                    else:
                        self.assertIsNotNone(table)
                finally:
                    handler.stop()

    def test_status_snapshot_schema(self):
        data = b"abcdefghijkl"
        with tempfile.TemporaryDirectory() as tmp:
            path, _ = make_torrent(os.path.join(tmp, "torrent"), data)
            settings = Settings(
                download_path=os.path.join(tmp, "downloads"),
                download_rate_limit_kbps=64,
            )
            handler = TorrentHandler(path, console=Console(), settings=settings)
            try:
                for index in range(3):
                    start = index * 4
                    handler.write_piece(index, data[start:start + 4])
                    handler.pm.mark_verified(index)
                snapshot = handler.status_snapshot()
                self.assertEqual(snapshot["schema"], 1)
                self.assertEqual(
                    set(snapshot["global"]),
                    {
                        "download_rate", "upload_rate", "downloaded",
                        "uploaded", "active", "total", "elapsed_seconds",
                    },
                )
                self.assertEqual(snapshot["global"]["total"], 1)
                self.assertEqual(snapshot["settings"], settings.to_dict())
                self.assertEqual(snapshot["selected_id"], handler.id)
                entry = snapshot["downloads"][0]
                legacy_entry_keys = {
                    "id", "name", "state", "progress", "downloaded",
                    "size", "download_rate", "upload_rate", "peers",
                    "eta_seconds", "pieces", "mse", "plain", "error",
                    "selected",
                }
                v3_entry_keys = legacy_entry_keys | {
                    "sequential", "mode", "ratio",
                }
                self.assertEqual(
                    set(entry),
                    v3_entry_keys if "sequential" in entry else legacy_entry_keys,
                )
                if "sequential" in entry:
                    self.assertEqual(entry["sequential"], handler.sequential)
                    self.assertEqual(entry["mode"], handler.mode_name)
                    self.assertEqual(entry["ratio"], handler.ratio)
                self.assertEqual(entry["id"], handler.id)
                self.assertEqual(entry["state"], "Seeding")
                self.assertEqual(entry["progress"], 1.0)
                self.assertEqual(entry["pieces"], "3/3")
                self.assertTrue(entry["selected"])
                self.assertIsNone(entry["error"])
                self.assertEqual(handler.download_limiter.rate, 64 * 1024)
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


class SettingsTest(unittest.TestCase):
    def test_defaults_roundtrip_and_files(self):
        settings = Settings()
        data = settings.to_dict()
        self.assertEqual(data["download_rate_limit_kbps"], 0)
        self.assertEqual(data["upload_rate_limit_kbps"], 0)
        self.assertEqual(data["max_connections_per_torrent"], 30)
        self.assertEqual(data["max_total_connections"], 120)
        self.assertEqual(data["max_active_downloads"], 4)
        self.assertEqual(data["tracker_reannounce_interval"], 30)
        self.assertEqual(data["numwant_normal"], 80)
        self.assertEqual(data["numwant_starved"], 100)
        self.assertEqual(data["download_path"], "./downloads/")
        self.assertTrue(data["enable_dht"])
        self.assertEqual(Settings.from_dict(data).to_dict(), data)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "settings.json")
            self.assertEqual(settings.save(path), path)
            loaded = Settings.load(path)
            self.assertEqual(loaded.to_dict(), data)
            instance = Settings()
            instance.load(path)
            self.assertEqual(instance.to_dict(), data)

    def test_from_dict_ignores_unknown_and_coerces(self):
        settings = Settings.from_dict({
            "unknown_key": 1,
            "download_rate_limit_kbps": "128",
            "upload_rate_limit_kbps": "32.0",
            "enable_dht": "false",
            "enable_lsd": "off",
            "enable_pex": "yes",
            "server_port": "8080",
            "ratio_limit": "1.5",
        })
        self.assertEqual(settings.download_rate_limit_kbps, 128)
        self.assertEqual(settings.upload_rate_limit_kbps, 32)
        self.assertFalse(settings.enable_dht)
        self.assertFalse(settings.enable_lsd)
        self.assertTrue(settings.enable_pex)
        self.assertEqual(settings.server_port, 8080)
        self.assertEqual(settings.ratio_limit, 1.5)
        self.assertFalse(hasattr(settings, "unknown_key"))

    def test_clamp_and_cli_overrides(self):
        settings = Settings(
            download_rate_limit_kbps=-5,
            max_active_downloads=0,
            tracker_min_interval=100,
            tracker_max_interval=50,
            max_inflight=10,
            max_inflight_endgame=5,
            server_port=99999,
        ).clamp()
        self.assertEqual(settings.download_rate_limit_kbps, 0)
        self.assertEqual(settings.max_active_downloads, 1)
        self.assertEqual(settings.tracker_max_interval, 100)
        self.assertEqual(settings.max_inflight_endgame, 10)
        self.assertEqual(settings.server_port, 65535)
        self.assertIs(settings.validate(), settings)

        overrides = Settings().apply_overrides({
            "download_rate": "64",
            "upload_rate": 32,
            "max_connections": "25",
            "starved_interval": "15",
            "numwant": "70",
            "starved_numwant": "90",
            "port": "9000",
        })
        self.assertEqual(overrides.download_rate_limit_kbps, 64)
        self.assertEqual(overrides.upload_rate_limit_kbps, 32)
        self.assertEqual(overrides.max_connections_per_torrent, 25)
        self.assertEqual(overrides.tracker_reannounce_interval, 15)
        self.assertEqual(overrides.numwant_normal, 70)
        self.assertEqual(overrides.numwant_starved, 90)
        self.assertEqual(overrides.server_port, 9000)


class CliSettingsTest(unittest.TestCase):
    def test_cli_overrides_and_settings_file(self):
        parser = _build_parser()
        args = parser.parse_intermixed_args([
            "--download-rate", "128",
            "one.torrent", "two.torrent",
            "--upload-rate", "64",
            "--max-connections", "40",
            "--starved-interval", "20",
            "--numwant", "90",
            "--starved-numwant", "110",
            "--download",
            "--port", "9090",
            "--file", "1",
        ])
        self.assertEqual(args.torrents, ["one.torrent", "two.torrent"])
        self.assertTrue(args.download)
        settings = _apply_cli_settings(Settings(), args)
        self.assertEqual(settings.download_rate_limit_kbps, 128)
        self.assertEqual(settings.upload_rate_limit_kbps, 64)
        self.assertEqual(settings.max_connections_per_torrent, 40)
        self.assertEqual(settings.tracker_reannounce_interval, 20)
        self.assertEqual(settings.numwant_normal, 90)
        self.assertEqual(settings.numwant_starved, 110)
        self.assertEqual(settings.server_port, 9090)

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "custom.json")
            Settings(download_rate_limit_kbps=256).save(path)
            args = parser.parse_intermixed_args([
                "one.torrent", "--settings", path,
                "--download-rate", "32", "--save-settings",
            ])
            loaded = _apply_cli_settings(_load_settings(args), args)
            self.assertEqual(loaded.config_path, path)
            self.assertEqual(loaded.download_rate_limit_kbps, 32)
            loaded.save()
            self.assertEqual(
                Settings.load(path).download_rate_limit_kbps, 32
            )

    def test_command_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _ = make_torrent(
                os.path.join(tmp, "a"), b"data", name="a.bin"
            )
            manager = TorrentManager(
                settings=Settings(
                    download_path=os.path.join(tmp, "downloads"),
                    enable_dht=False,
                    enable_lsd=False,
                ),
                console=Console(file=io.StringIO()),
            )
            with patch.object(TorrentHandler, "start",
                              TorrentManagerTest._fake_start), \
                    patch.object(TorrentHandler, "stop",
                                 TorrentManagerTest._fake_stop):
                try:
                    torrent_id = manager.add(path)
                    handle = _make_command_handler(manager)
                    self.assertTrue(handle("set_download_rate", 256))
                    self.assertEqual(
                        manager.settings.download_rate_limit_kbps, 256
                    )
                    self.assertFalse(handle("set_upload_rate", None))
                    self.assertTrue(handle("pause", torrent_id))
                    self.assertEqual(
                        manager.status_snapshot()["downloads"][0]["state"],
                        "Paused",
                    )
                    self.assertTrue(handle("resume", torrent_id))
                    self.assertFalse(handle("unknown", None))
                finally:
                    manager.stop()


class RateLimiterTest(unittest.TestCase):
    def test_unlimited(self):
        limiter = RateLimiter()
        started = time.monotonic()
        self.assertEqual(limiter.acquire(10 ** 9), 0.0)
        self.assertLess(time.monotonic() - started, 0.1)
        self.assertEqual(limiter.rate, 0.0)
        limiter.configure(1024)
        self.assertEqual(limiter.rate, 1024.0)

    def test_waits_and_timeout(self):
        limiter = RateLimiter(200000)
        waited = limiter.acquire(20000)
        self.assertGreaterEqual(waited, 0.05)
        self.assertLess(waited, 1.0)

        slow = RateLimiter(100)
        with self.assertRaises(TimeoutError):
            slow.acquire(1000, timeout=0.05)
        self.assertEqual(slow.acquire(0), 0.0)

    def test_composite_limiters(self):
        composite = CompositeRateLimiter([RateLimiter(), RateLimiter()])
        self.assertEqual(composite.acquire(4096), 0.0)
        composite.configure(2048)
        self.assertTrue(all(
            limiter.rate == 2048.0 for limiter in composite.limiters
        ))


class TorrentManagerTest(unittest.TestCase):
    @staticmethod
    def _fake_start(handler, peers=None):
        handler._paused = False
        handler.stop_event.clear()
        handler._started_at = time.monotonic()
        return handler

    @staticmethod
    def _fake_stop(handler):
        handler.stop_event.set()

    def _make_manager(self, tmp, **overrides):
        values = {
            "download_path": os.path.join(tmp, "downloads"),
            "max_active_downloads": 1,
            "download_rate_limit_kbps": 64,
            "upload_rate_limit_kbps": 32,
            "enable_dht": False,
            "enable_lsd": False,
        }
        values.update(overrides)
        console = Console(file=io.StringIO())
        return TorrentManager(settings=Settings(**values), console=console)

    def test_queue_pause_resume_limits_and_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            first_path, _ = make_torrent(
                os.path.join(tmp, "a"), b"aaaa", name="one.bin"
            )
            second_path, _ = make_torrent(
                os.path.join(tmp, "b"), b"bbbb", name="two.bin"
            )
            manager = self._make_manager(tmp)
            with patch.object(TorrentHandler, "start", self._fake_start), \
                    patch.object(TorrentHandler, "stop", self._fake_stop):
                try:
                    first_id = manager.add(first_path)
                    second_id = manager.add(second_path)
                    self.assertNotEqual(first_id, second_id)
                    self.assertIs(manager.get_handler(first_id).manager, manager)
                    self.assertEqual(manager.selected_id, first_id)
                    with self.assertRaises(TypeError):
                        manager.handlers[first_id] = None

                    snapshot = manager.status_snapshot()
                    self.assertEqual(snapshot["schema"], 1)
                    self.assertEqual(snapshot["global"]["total"], 2)
                    self.assertEqual(snapshot["global"]["active"], 0)
                    self.assertEqual(
                        [entry["state"] for entry in snapshot["downloads"]],
                        ["Queued", "Queued"],
                    )
                    self.assertTrue(snapshot["downloads"][0]["selected"])
                    self.assertEqual(snapshot["settings"], manager.settings.to_dict())

                    manager.start()
                    snapshot = manager.status_snapshot()
                    self.assertEqual(
                        [entry["state"] for entry in snapshot["downloads"]],
                        ["Downloading", "Queued"],
                    )
                    self.assertEqual(snapshot["global"]["active"], 1)

                    self.assertTrue(manager.pause(first_id))
                    snapshot = manager.status_snapshot()
                    self.assertEqual(
                        [entry["state"] for entry in snapshot["downloads"]],
                        ["Paused", "Downloading"],
                    )

                    self.assertTrue(manager.resume(first_id))
                    snapshot = manager.status_snapshot()
                    self.assertEqual(
                        [entry["state"] for entry in snapshot["downloads"]],
                        ["Queued", "Downloading"],
                    )

                    self.assertTrue(manager.set_setting("max_active_downloads", 2))
                    snapshot = manager.status_snapshot()
                    self.assertEqual(
                        [entry["state"] for entry in snapshot["downloads"]],
                        ["Downloading", "Downloading"],
                    )

                    self.assertTrue(
                        manager.set_setting("download_rate_limit_kbps", 128)
                    )
                    self.assertEqual(
                        manager.settings.download_rate_limit_kbps, 128
                    )
                    self.assertEqual(manager.download_limiter.rate, 128 * 1024)
                    self.assertEqual(
                        manager.get_handler(first_id).download_limiter.limiters[0].rate,
                        128 * 1024,
                    )
                    self.assertFalse(manager.set_setting("not_a_setting", 1))

                    self.assertTrue(manager.select_next())
                    self.assertEqual(manager.selected_id, second_id)
                    self.assertTrue(manager.remove(first_id))
                    self.assertIsNone(manager.get_handler(first_id))
                    snapshot = manager.status_snapshot()
                    self.assertEqual(snapshot["global"]["total"], 1)
                    self.assertEqual(snapshot["downloads"][0]["id"], second_id)
                    self.assertEqual(snapshot["selected_id"], second_id)

                    path = os.path.join(tmp, "saved.json")
                    self.assertEqual(manager.save_settings(path), path)
                    self.assertTrue(os.path.exists(path))
                finally:
                    manager.stop()

    def test_paused_add_and_wait_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _ = make_torrent(os.path.join(tmp, "a"), b"data", name="a.bin")
            manager = self._make_manager(tmp)
            with patch.object(TorrentHandler, "start", self._fake_start), \
                    patch.object(TorrentHandler, "stop", self._fake_stop):
                try:
                    torrent_id = manager.add(path, paused=True)
                    snapshot = manager.status_snapshot()
                    self.assertEqual(snapshot["downloads"][0]["state"], "Paused")
                    manager.start()
                    self.assertEqual(
                        manager.status_snapshot()["downloads"][0]["state"],
                        "Paused",
                    )
                    self.assertTrue(manager.resume(torrent_id))
                    self.assertEqual(
                        manager.status_snapshot()["downloads"][0]["state"],
                        "Downloading",
                    )
                    self.assertFalse(manager.wait(timeout=0.1))
                finally:
                    manager.stop()


def _magnet_value(parsed, names):
    for name in names:
        if isinstance(parsed, dict):
            if name in parsed:
                return parsed[name]
        elif hasattr(parsed, name):
            return getattr(parsed, name)
    raise AssertionError(f"missing any of {names!r} in {parsed!r}")


def _magnet_hash_hex(parsed):
    value = _magnet_value(
        parsed, ("info_hash", "infohash", "info_hash_hex", "hash", "xt")
    )
    if isinstance(value, str):
        value = value.strip()
        if value.lower().startswith("urn:btih:"):
            value = value.split(":", 2)[2]
        return value.lower()
    return bytes(value).hex()


def _magnet_name(parsed):
    return _magnet_value(parsed, ("name", "display_name", "dn", "title"))


def _magnet_trackers(parsed):
    return list(
        _magnet_value(
            parsed,
            ("trackers", "tracker_urls", "tr", "announce", "announces", "announce_list"),
        )
    )


def _find_magnet_parser():
    if magnet is None:
        return None
    for name in (
        "parse_magnet",
        "parse_magnet_uri",
        "parse_magnet_link",
        "parse",
        "parse_uri",
    ):
        candidate = getattr(magnet, name, None)
        if callable(candidate):
            return candidate
    link_class = getattr(magnet, "MagnetLink", None)
    if link_class is not None:
        for name in ("parse", "from_uri", "from_magnet"):
            candidate = getattr(link_class, name, None)
            if callable(candidate):
                return candidate
        if callable(link_class):
            return link_class
    return None


_PARSE_MAGNET = _find_magnet_parser()


@unittest.skipIf(_PARSE_MAGNET is None, "magnet.py parser not available in this worktree")
class MagnetParsingTest(unittest.TestCase):
    INFO_HEX = "0123456789abcdef0123456789abcdef01234567"

    def test_hex_xt_name_and_repeated_trackers(self):
        uri = (
            f"magnet:?xt=urn:btih:{self.INFO_HEX}"
            "&dn=Example%20File"
            "&tr=udp%3A%2F%2Ftracker.one%3A80%2Fannounce"
            "&tr=http%3A%2F%2Ftracker.two%2Fannounce"
        )
        parsed = _PARSE_MAGNET(uri)
        self.assertEqual(_magnet_hash_hex(parsed), self.INFO_HEX)
        self.assertEqual(_magnet_name(parsed), "Example File")
        self.assertEqual(
            _magnet_trackers(parsed),
            [
                "udp://tracker.one:80/announce",
                "http://tracker.two/announce",
            ],
        )

    def test_base32_xt(self):
        base32 = base64.b32encode(bytes.fromhex(self.INFO_HEX)).decode("ascii")
        self.assertEqual(len(base32), 32)
        parsed = _PARSE_MAGNET(f"magnet:?xt=urn:btih:{base32}")
        self.assertEqual(_magnet_hash_hex(parsed), self.INFO_HEX)

    def test_unknown_parameters_are_ignored(self):
        uri = (
            f"magnet:?xt=urn:btih:{self.INFO_HEX}"
            "&dn=Mixed%2BName"
            "&xl=12345&foo=bar&so=0-1-2"
            "&tr=udp%3A%2F%2Ftracker.example%3A6969%2Fannounce"
        )
        parsed = _PARSE_MAGNET(uri)
        self.assertEqual(_magnet_hash_hex(parsed), self.INFO_HEX)
        self.assertEqual(_magnet_name(parsed), "Mixed+Name")
        self.assertEqual(
            _magnet_trackers(parsed),
            ["udp://tracker.example:6969/announce"],
        )


class DashboardMetadataStateTest(unittest.TestCase):
    @staticmethod
    def _snapshot(**overrides):
        entry = {
            "id": "magnet-1",
            "name": "0123456789abcdef0123456789abcdef01234567",
            "state": "Fetching metadata",
            "progress": 0.0,
            "downloaded": 0,
            "size": 0,
            "download_rate": 0,
            "upload_rate": 0,
            "peers": 0,
            "eta_seconds": None,
            "pieces": "0/0",
            "mse": None,
            "plain": None,
            "error": None,
            "selected": True,
        }
        entry.update(overrides)
        return {
            "schema": 1,
            "global": {
                "download_rate": 0,
                "upload_rate": 0,
                "downloaded": 0,
                "uploaded": 0,
                "active": 1,
                "total": 1,
                "elapsed_seconds": 0.0,
            },
            "downloads": [entry],
            "settings": {},
            "selected_id": entry["id"],
        }

    @staticmethod
    def _render(snapshot, show_details=True):
        dashboard = Dashboard()
        dashboard._show_details = show_details
        dashboard.set_status_provider(lambda: snapshot)
        stream = io.StringIO()
        console = Console(file=stream, width=200, color_system=None, force_terminal=False)
        console.print(dashboard.render())
        return stream.getvalue()

    def test_metadata_state_helpers(self):
        self.assertTrue(_is_fetching_metadata("Fetching metadata"))
        self.assertTrue(_is_fetching_metadata("fetching metadata"))
        self.assertFalse(_is_fetching_metadata("Downloading"))
        self.assertFalse(_is_fetching_metadata(None))
        self.assertEqual(_state_style("Fetching metadata"), "magenta")
        self.assertEqual(_state_style("fetching metadata"), "magenta")
        self.assertEqual(_state_style("Downloading"), "green")
        self.assertEqual(_state_style("Unknown"), "")

        self.assertEqual(
            _display_size({"state": "Fetching metadata", "size": 0}), "--"
        )
        self.assertEqual(
            _display_size({"state": "Fetching metadata", "size": None}), "--"
        )
        self.assertEqual(
            _display_size({"state": "Fetching metadata", "size": 2048}),
            "2.0 KiB",
        )
        self.assertEqual(_display_size({"state": "Downloading", "size": 0}), "0 B")
        self.assertEqual(
            _display_pieces({"state": "Fetching metadata", "pieces": "0/0"}), "-"
        )
        self.assertEqual(
            _display_pieces({"state": "Fetching metadata", "pieces": None}), "-"
        )
        self.assertEqual(
            _display_pieces({"state": "Fetching metadata", "pieces": "2/3"}),
            "2/3",
        )
        self.assertEqual(_display_pieces({"state": "Downloading", "pieces": "0/0"}), "0/0")
        self.assertEqual(format_bytes(0), "0 B")

    def test_dashboard_renders_fetching_metadata_snapshot(self):
        output = self._render(self._snapshot())
        self.assertIn("Fetching metadata", output)
        self.assertIn("0123456789abcdef0123456789abcdef01234567"[:31], output)
        self.assertNotIn("0/0", output)
        self.assertIn("--", output)

    def test_dashboard_uses_display_name_for_magnet(self):
        output = self._render(self._snapshot(name="ubuntu-iso", size=4096, pieces="0/0"))
        self.assertIn("Fetching metadata", output)
        self.assertIn("ubuntu-iso", output)
        self.assertIn("--", output)

    def test_dashboard_renders_normal_download_unchanged(self):
        output = self._render(
            self._snapshot(
                name="payload.bin",
                state="Downloading",
                size=4096,
                pieces="1/4",
            )
        )
        self.assertIn("payload.bin", output)
        self.assertIn("Downloading", output)
        self.assertIn("4.0 KiB", output)
        self.assertIn("1/4", output)
        self.assertNotIn("Fetching metadata", output)


class DashboardV3Test(unittest.TestCase):
    @staticmethod
    def _snapshot(**overrides):
        entry = {
            "id": "torrent-1",
            "name": "payload.bin",
            "state": "Downloading",
            "progress": 0.5,
            "downloaded": 2048,
            "uploaded": 1024,
            "size": 4096,
            "download_rate": 1024,
            "upload_rate": 512,
            "peers": 2,
            "eta_seconds": 2.0,
            "pieces": "1/2",
            "mse": "1/0",
            "plain": "0/0",
            "error": None,
            "selected": True,
        }
        entry.update(overrides)
        return {
            "schema": 1,
            "global": {
                "download_rate": 1024,
                "upload_rate": 512,
                "downloaded": 2048,
                "uploaded": 1024,
                "active": 1,
                "total": 1,
                "elapsed_seconds": 30.0,
            },
            "downloads": [entry],
            "settings": {
                "download_rate_limit_kbps": 128,
                "upload_rate_limit_kbps": 64,
                "max_total_connections": 120,
                "max_connections_per_torrent": 30,
                "ratio_limit": 1.5,
                "seed_time_limit": 3600,
                "upload_slots": 4,
                "optimistic_unchoke_interval": 30,
            },
            "selected_id": entry["id"],
            "sequential": True,
            "mode": "Sequential",
            "modes": {entry["id"]: "Sequential"},
            "ratio": 0.5,
            "connections": 1,
            "session_path": "session.json",
        }

    @staticmethod
    def _render(snapshot, show_details=True, show_settings=True, width=240):
        dashboard = Dashboard()
        dashboard._show_details = show_details
        dashboard._show_settings = show_settings
        dashboard.set_status_provider(lambda: snapshot)
        stream = io.StringIO()
        console = Console(
            file=stream, width=width, color_system=None, force_terminal=False
        )
        console.print(dashboard.render())
        return dashboard, stream.getvalue()

    def test_ratio_mode_and_limit_helpers(self):
        self.assertEqual(format_ratio(0), "0.00")
        self.assertEqual(format_ratio("1.234"), "1.23")
        self.assertEqual(format_ratio(None), "--")
        self.assertEqual(format_ratio(-1), "--")
        self.assertEqual(format_ratio("n/a"), "--")
        self.assertEqual(format_ratio(float("inf")), "--")
        self.assertEqual(format_ratio(float("nan")), "--")

        self.assertTrue(_as_bool(True))
        self.assertTrue(_as_bool("yes"))
        self.assertTrue(_as_bool("on"))
        self.assertFalse(_as_bool("0"))
        self.assertFalse(_as_bool("normal"))
        self.assertEqual(_as_bool("maybe", default=True), True)

        self.assertIsNone(_snapshot_mode({}, "x"))
        self.assertEqual(
            _snapshot_mode({"modes": {"x": "Sequential"}}, "x"), "Sequential"
        )
        self.assertEqual(
            _snapshot_mode({"selected_id": "x", "mode": "Linear"}, "x"), "Linear"
        )
        self.assertIsNone(
            _snapshot_mode({"selected_id": "y", "mode": "Linear"}, "x")
        )
        self.assertIsNone(_snapshot_sequential({}, "x"))
        self.assertTrue(
            _snapshot_sequential({"sequential": True, "selected_id": "x"}, "x")
        )
        self.assertFalse(
            _snapshot_sequential({"sequential": False, "selected_id": "x"}, "x")
        )
        self.assertTrue(_snapshot_sequential({}, "x", mode="Sequential"))
        self.assertFalse(_snapshot_sequential({}, "x", mode="Streaming"))
        self.assertEqual(_snapshot_ratio({"ratio": 1.5}), "1.50")
        self.assertEqual(_snapshot_ratio({"ratio": 0}), "0.00")
        self.assertIsNone(_snapshot_ratio({}))
        self.assertIsNone(_snapshot_ratio(None))

        limits = _settings_limit_line({
            "download_rate_limit_kbps": 0,
            "upload_rate_limit_kbps": 64,
            "ratio_limit": 0,
            "seed_time_limit": 3600,
            "max_total_connections": 120,
            "max_connections_per_torrent": 30,
            "upload_slots": 4,
            "optimistic_unchoke_interval": 30,
        })
        self.assertIn("Down unlimited", limits)
        self.assertIn("Up 64 KiB/s", limits)
        self.assertIn("Ratio limit unlimited", limits)
        self.assertIn("Seed time limit 01:00:00", limits)
        self.assertIn("Max conn 120", limits)
        self.assertIn("Per torrent 30", limits)
        self.assertIn("Upload slots 4", limits)
        self.assertIn("Optimistic 30s", limits)
        self.assertEqual(_settings_limit_line({}), "")
        self.assertEqual(_settings_limit_line(None), "")

    def test_key_map_and_help_overlay(self):
        for key in ("h", "a", "o", "w", " "):
            self.assertIn(key, KEY_COMMANDS)
        self.assertEqual(KEY_COMMANDS["h"], "toggle_help")
        self.assertEqual(KEY_COMMANDS["a"], "add_source")
        self.assertEqual(KEY_COMMANDS["o"], "toggle_sequential")
        self.assertEqual(KEY_COMMANDS["w"], "save_session")
        self.assertEqual(KEY_COMMANDS[" "], "toggle_pause")
        for token in ("h help", "a add source", "o sequential", "w save", "space pause"):
            self.assertIn(token, KEY_HELP)

        dashboard = Dashboard()
        dashboard.set_status_provider(self._snapshot)
        self.assertFalse(dashboard.handle_key("?"))
        self.assertTrue(dashboard.handle_key("h"))
        self.assertTrue(dashboard._show_help)
        stream = io.StringIO()
        console = Console(
            file=stream, width=240, color_system=None, force_terminal=False
        )
        console.print(dashboard.render())
        output = stream.getvalue()
        self.assertIn("Help (press h to close)", output)
        self.assertIn("Toggle sequential piece order", output)
        self.assertIn("Save the session and current settings", output)
        self.assertTrue(dashboard.handle_key("h"))
        self.assertFalse(dashboard._show_help)

    def test_handle_key_emits_v3_commands(self):
        dashboard = Dashboard()
        calls = []
        dashboard.set_status_provider(self._snapshot)
        dashboard.set_command_handler(lambda command, payload=None: calls.append((command, payload)))
        dashboard.render()

        self.assertTrue(dashboard.handle_key("a"))
        self.assertTrue(dashboard.handle_key("w"))
        self.assertTrue(dashboard.handle_key("o"))
        self.assertTrue(dashboard.handle_key(" "))
        self.assertEqual(
            calls,
            [
                ("add_source", None),
                ("save_session", None),
                ("save_settings", None),
                ("toggle_sequential", "torrent-1"),
                ("pause", "torrent-1"),
            ],
        )

        calls.clear()
        dashboard.set_status_provider(lambda: self._snapshot(state="Paused"))
        dashboard.render()
        self.assertTrue(dashboard.handle_key(" "))
        self.assertEqual(calls, [("resume", "torrent-1")])

    def test_dashboard_renders_sequential_ratio_and_limits(self):
        _, output = self._render(self._snapshot())
        self.assertIn("Mode", output)
        self.assertIn("Sequential", output)
        self.assertIn("Ratio", output)
        self.assertIn("0.50", output)
        self.assertIn("Settings", output)
        self.assertIn("Down 128 KiB/s", output)
        self.assertIn("Up 64 KiB/s", output)
        self.assertIn("Ratio limit 1.50", output)
        self.assertIn("Seed time limit 01:00:00", output)
        self.assertIn("Max conn 120", output)
        self.assertIn("Per torrent 30", output)
        self.assertIn("Upload slots 4", output)
        self.assertIn("Optimistic 30s", output)

    def test_details_uses_top_level_snapshot_fields(self):
        snapshot = self._snapshot()
        snapshot.update({
            "sequential": False,
            "mode": "Streaming",
            "modes": {"torrent-1": "Streaming"},
            "ratio": 1.25,
            "connections": 3,
            "session_path": "saved-session.json",
        })
        _, output = self._render(snapshot)
        self.assertIn("Mode", output)
        self.assertIn("Streaming", output)
        self.assertIn("off", output)
        self.assertIn("Ratio", output)
        self.assertIn("1.25", output)
        self.assertIn("Conn 3", output)

    def test_details_falls_back_to_entry_fields(self):
        snapshot = self._snapshot()
        for key in (
            "sequential", "mode", "modes", "ratio", "connections",
            "session_path",
        ):
            snapshot.pop(key, None)
        entry = snapshot["downloads"][0]
        entry.update({
            "sequential": True,
            "mode": "Sequential",
            "ratio": 0.75,
        })
        _, output = self._render(snapshot)
        self.assertIn("Mode", output)
        self.assertIn("Sequential", output)
        self.assertIn("on", output)
        self.assertIn("Ratio", output)
        self.assertIn("0.75", output)

    def test_dashboard_tolerates_snapshot_without_v3_fields(self):
        snapshot = self._snapshot()
        for key in (
            "sequential", "mode", "modes", "ratio", "connections",
            "session_path",
        ):
            snapshot.pop(key, None)
        _, output = self._render(snapshot, show_settings=False)
        self.assertIn("payload.bin", output)
        self.assertNotIn("Sequential", output)
        self.assertNotIn("Ratio", output)

    def test_modes_mapping_overrides_selected_mode(self):
        snapshot = self._snapshot()
        snapshot.update({
            "sequential": True,
            "mode": "Sequential",
            "modes": {"torrent-1": "Streaming"},
            "ratio": 1.25,
            "connections": 3,
            "session_path": "session.json",
        })
        _, output = self._render(snapshot)
        self.assertIn("Streaming", output)
        self.assertIn("off", output)
        self.assertIn("1.25", output)
        self.assertIn("Conn 3", output)

    def test_add_source_falls_back_to_add_command(self):
        dashboard = Dashboard()
        calls = []

        def handler(command, payload=None):
            calls.append((command, payload))
            return command == "add"

        dashboard.set_command_handler(handler)
        self.assertTrue(dashboard.handle_key("a"))
        self.assertEqual(calls, [("add_source", None), ("add", None)])

    def test_add_source_prompts_when_handler_needs_source(self):
        dashboard = Dashboard()
        calls = []

        def handler(command, payload=None):
            calls.append((command, payload))
            return command == "add" and isinstance(payload, str) and payload

        dashboard.set_command_handler(handler)
        dashboard._prompt_source = lambda: "magnet:?xt=urn:btih:abc"
        self.assertTrue(dashboard.handle_key("a"))
        self.assertEqual(
            calls,
            [
                ("add_source", None),
                ("add", None),
                ("add", "magnet:?xt=urn:btih:abc"),
            ],
        )

    def test_non_tty_without_snapshot_does_not_fail(self):
        dashboard = Dashboard()
        dashboard.console = Console(
            file=io.StringIO(), width=80, color_system=None, force_terminal=False
        )
        dashboard.render()
        self.assertTrue(dashboard.handle_key("h"))
        self.assertTrue(dashboard.handle_key("a"))
        self.assertTrue(dashboard.handle_key(" "))
        stream = io.StringIO()
        dashboard.console = Console(
            file=stream, width=120, color_system=None, force_terminal=False
        )
        dashboard.console.print(dashboard.render())
        self.assertIn("Starting...", stream.getvalue())
        self.assertIn("Help (press h to close)", stream.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)



class BEP52TorrentTest(unittest.TestCase):
    def _make_v2_torrent(self, tmp, data, piece_length=16384):
        # Two 16KiB blocks data -> two leaves -> root.
        leaves = [
            hashlib.sha256(data[i:i + BLOCK_SIZE_V2_TEST]).digest()
            for i in range(0, len(data), BLOCK_SIZE_V2_TEST)
        ]
        while len(leaves) % 2:
            leaves.append(bytes(32))
        root = hashlib.sha256(leaves[0] + leaves[1]).digest()
        piece_layer = b"".join(leaves)
        name = b"v2.bin"
        info = {
            b"name": name,
            b"piece length": piece_length,
            b"meta version": 2,
            b"file tree": {
                name: {
                    b"": {
                        b"length": len(data),
                        b"pieces root": root,
                    }
                }
            },
        }
        torrent = {
            b"info": info,
            b"piece layers": {root: piece_layer},
            b"announce": b"http://tracker.example/announce",
        }
        path = os.path.join(tmp, "v2.torrent")
        with open(path, "wb") as f:
            f.write(bencodepy.encode(torrent))
        return path, root, info

    def test_parse_v2_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
            path, root, info = self._make_v2_torrent(tmp, data)
            parsed = parse_torrent(path)
            self.assertEqual(parsed["meta_version"], 2)
            self.assertFalse(parsed["hybrid"])
            self.assertEqual(len(parsed["info_hash"]), 20)
            self.assertEqual(len(parsed["info_hash_v2"]), 32)
            self.assertEqual(parsed["info_hash_v2_truncated"], parsed["info_hash"])
            self.assertEqual(parsed["piece_layers"][root], b"".join(
                hashlib.sha256(data[i:i + BLOCK_SIZE_V2_TEST]).digest()
                for i in range(0, len(data), BLOCK_SIZE_V2_TEST)
            ))
            self.assertEqual(parsed["length"], len(data))

    def test_parse_hybrid(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
            path, root, info = self._make_v2_torrent(tmp, data)
            # add v1 fields describing same data
            piece_length = info[b"piece length"]
            info[b"pieces"] = b"".join(
                hashlib.sha1(data[i:i + piece_length]).digest()
                for i in range(0, len(data), piece_length)
            )
            info[b"length"] = len(data)
            with open(path, "wb") as f:
                f.write(bencodepy.encode({
                    b"info": info,
                    b"piece layers": {root: b"".join(
                        hashlib.sha256(data[i:i + BLOCK_SIZE_V2_TEST]).digest()
                        for i in range(0, len(data), BLOCK_SIZE_V2_TEST)
                    )},
                    b"announce": b"http://tracker.example/announce",
                }))
            parsed = parse_torrent(path)
            self.assertTrue(parsed["hybrid"])
            self.assertEqual(len(parsed["info_hash_v1"]), 20)
            self.assertEqual(len(parsed["info_hash_v2"]), 32)
            self.assertEqual(parsed["info_hash"], parsed["info_hash_v1"])

    def test_build_v2_piece_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
            path, root, _ = self._make_v2_torrent(tmp, data)
            parsed = parse_torrent(path)
            hashes, total, padding = build_v2_piece_hashes(parsed)
            # piece_length is 16KiB, so 32KiB of data covers two pieces.
            self.assertEqual(total, 2)
            self.assertEqual(padding, set())
            self.assertEqual(len(hashes), 64)
            self.assertEqual(hashes, b"".join(
                hashlib.sha256(data[i:i + BLOCK_SIZE_V2_TEST]).digest()
                for i in range(0, len(data), BLOCK_SIZE_V2_TEST)
            ))


BLOCK_SIZE_V2_TEST = 16384


class BEP52MerkleTest(unittest.TestCase):
    def test_validate_piece_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
            path, root, info = BEP52TorrentTest._make_v2_torrent(self, tmp, data)
            parsed = parse_torrent(path)
            ok, err = validate_piece_layers(parsed)
            self.assertTrue(ok)
            self.assertIsNone(err)

    def test_v2_metadata_hash_matches(self):
        data = b"test metadata"
        h = TorrentHandler.__new__(TorrentHandler)
        h.info_hash = hashlib.sha256(data).digest()[:20]
        h.info_hash_v2 = hashlib.sha256(data).digest()
        self.assertTrue(h._metadata_hash_matches(data))
        self.assertFalse(h._metadata_hash_matches(b"other"))

    def test_hybrid_layout_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
            path, root, _info = BEP52TorrentTest._make_v2_torrent(self, tmp, data)
            parsed = parse_torrent(path)
            ok, err = validate_hybrid_layout(parsed)
            self.assertTrue(ok, err)

    def test_merkle_root_and_proofs(self):
        from storage import merkle_root_and_proofs, validate_v2_hashes_proof
        data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
        root, piece_layer, layers = merkle_root_and_proofs(data, BLOCK_SIZE_V2_TEST)
        self.assertEqual(len(root), 32)
        self.assertEqual(len(piece_layer), 2)
        self.assertEqual(piece_layer[0], hashlib.sha256(data[:BLOCK_SIZE_V2_TEST]).digest())

    def test_hash_request_reject_message_format(self):
        # Verify the BEP-52 message IDs are handled without crashing.
        # We build a minimal handler-like object.
        class DummyPM:
            def has_piece(self, i): return False
        class DummyHandler:
            torrent_info = {"meta_version": 1}
            pm = DummyPM()
        # No network; just ensure methods exist and return None/reject cleanly.
        from peerconnection import PeerConnection
        pc = PeerConnection.__new__(PeerConnection)
        pc.handler = DummyHandler()
        pc.sent = []
        pc.send = lambda msg: pc.sent.append(msg)
        # hash request payload: root(32)+base(4)+index(4)+length(4)+proof(4)
        payload = (b"\x00" * 32) + struct.pack(">IIII", 0, 0, 2, 0)
        pc._handle_hash_request(payload)
        self.assertEqual(len(pc.sent), 1)
        msg = pc.sent[0]
        msg_len = struct.unpack(">I", msg[:4])[0]
        self.assertEqual(msg[4], 23)  # reject
        self.assertEqual(msg_len, 1 + 1 + len(payload))



class UTPProtocolTest(unittest.TestCase):
    def test_listener_accept_and_data(self):
        import socket as _socket
        import threading
        from utp import UTPConnection, UTPListener, UTPSocketAdapter

        listener = UTPListener(host='127.0.0.1', port=0).start()
        client_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        client_sock.bind(('127.0.0.1', 0))
        client_conn = UTPConnection(client_sock, ('127.0.0.1', listener.port))
        client_conn.max_window = 1024 * 1024

        result = {}
        def client_side():
            ok = client_conn.connect(timeout=2.0)
            result['ok'] = ok
            if ok:
                UTPSocketAdapter(client_conn, timeout=2.0).sendall(b'utp-listener')
        t = threading.Thread(target=client_side, daemon=True)
        t.start()

        server = listener.accept(timeout=2.0)
        if server is not None:
            server.settimeout(2.0)
            payload = server.recv(len(b'utp-listener'))
        else:
            payload = b''
        t.join(timeout=2.0)
        listener.stop()
        client_sock.close()
        self.assertTrue(result.get('ok'))
        self.assertEqual(payload, b'utp-listener')

    def test_loopback_adapter(self):
        # Prove the uTP transport can carry bytes over UDP loopback.
        import socket as _socket
        import threading
        from utp import UTPConnection, UTPSocketAdapter
        server_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        server_sock.bind(('127.0.0.1', 0))
        server_port = server_sock.getsockname()[1]
        client_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        client_sock.bind(('127.0.0.1', 0))
        client_port = client_sock.getsockname()[1]

        server_conn = UTPConnection(server_sock, ('127.0.0.1', client_port), conn_id_recv=2001, conn_id_send=2000)
        client_conn = UTPConnection(client_sock, ('127.0.0.1', server_port), conn_id_recv=2000, conn_id_send=2001)

        # Manually establish connected state for deterministic test.
        server_conn.state = UTPConnection.STATE_CONNECTED
        client_conn.state = UTPConnection.STATE_CONNECTED
        server_conn.seq_nr = 1
        server_conn.ack_nr = 0
        server_conn.max_window = 1024 * 1024
        client_conn.seq_nr = 1
        client_conn.ack_nr = 0
        client_conn.max_window = 1024 * 1024

        payload = b'hello-utp' * 20
        def sender():
            UTPSocketAdapter(client_conn, timeout=2.0).sendall(payload)
        t = threading.Thread(target=sender, daemon=True)
        t.start()
        received = b''
        adapter = UTPSocketAdapter(server_conn, timeout=2.0)
        deadline = time.time() + 2.0
        while len(received) < len(payload) and time.time() < deadline:
            chunk = adapter.recv(len(payload) - len(received))
            if chunk:
                received += chunk
        t.join(timeout=1.0)
        server_sock.close()
        client_sock.close()
        self.assertEqual(received, payload)

    def test_packet_roundtrip(self):
        pkt = UTPPacket(
            type=4,
            connection_id=0x1234,
            timestamp_us=0x11223344,
            timestamp_diff_us=0x55667788,
            wnd_size=65535,
            seq_nr=1,
            ack_nr=0,
            payload=b"hello",
        )
        raw = pkt.pack()
        self.assertEqual(len(raw), 25)
        out = UTPPacket.unpack(raw)
        self.assertEqual(out.type, 4)
        self.assertEqual(out.connection_id, 0x1234)
        self.assertEqual(out.payload, b"hello")
        self.assertEqual(out.seq_nr, 1)

    def test_selective_ack(self):
        encoded = encode_selective_ack([2, 5, 10])
        self.assertEqual(len(encoded) % 4, 0)
        acked = decode_selective_ack(encoded, 100)
        self.assertEqual(acked, {102, 105, 110})

    def test_v2_hash_request_roundtrip(self):
        import io
        from peerconnection import PeerConnection
        from storage import merkle_root_and_proofs, build_v2_merkle_proof

        data = os.urandom(BLOCK_SIZE_V2_TEST * 2)
        root, piece_layer, layers = merkle_root_and_proofs(data, BLOCK_SIZE_V2_TEST)
        hashes, proof_hashes, err = build_v2_merkle_proof(
            file_data=data,
            piece_length=BLOCK_SIZE_V2_TEST,
            base_layer=0,
            index=0,
            length=2,
            proof_layers=1,
        )
        self.assertIsNone(err)

        pc = PeerConnection.__new__(PeerConnection)
        pc.pending_hash_requests = {}
        pc._hash_request_seq = 0
        pc.sent = []
        pc.send = lambda msg: pc.sent.append(msg)
        self.assertTrue(pc._send_hash_request(root, 0, 0, 2, 1))
        req = pc.sent[0]
        payload = req[5:]
        self.assertEqual(payload[:32], root)
        self.assertEqual(struct.unpack(">IIII", payload[32:48]), (0, 0, 2, 1))

        from storage import validate_v2_hashes_proof
        ok, err = validate_v2_hashes_proof(
            root, 0, 0, 2, 1, proof_hashes, hashes,
            piece_length=BLOCK_SIZE_V2_TEST, expected_piece_count=2,
        )
        self.assertTrue(ok, err)

    def test_packet_header_layout(self):
        pkt = UTPPacket(type=0, version=1, connection_id=0xFFFF,
                        seq_nr=0xFFFF, ack_nr=0x1234)
        raw = pkt.pack()
        # type/version must be high nibble/low nibble of first byte
        self.assertEqual(raw[0], 0x01)
        self.assertEqual(raw[1], 0)
        out = UTPPacket.unpack(raw)
        self.assertEqual(out.version, 1)
        self.assertEqual(out.connection_id, 0xFFFF)
