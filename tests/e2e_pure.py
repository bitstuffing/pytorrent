"""Pure-Python end-to-end test (no external torrent client).

Runs a tiny in-process seeder + local tracker + our downloader + HTTP range
server.  Proves:
- download works
- Range seek moves the piece cursor and serves the requested bytes before the
  whole file is complete
"""

import hashlib
import os
import shutil
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import bencodepy  # noqa: E402
import config  # noqa: E402
from streaming import TorrentStreamServer  # noqa: E402
from torrenthandler import TorrentHandler  # noqa: E402
from tracker import TrackerServer  # noqa: E402

WORK = os.path.join(ROOT, ".e2e")
SEED_DIR = os.path.join(WORK, "seed")
PAYLOAD = os.path.join(SEED_DIR, "payload.bin")
TORRENT = os.path.join(WORK, "payload.torrent")
PIECE_LEN = 256 * 1024
SIZE_MB = 32


def log(msg):
    print(f"[e2e] {msg}", flush=True)


def make_payload():
    os.makedirs(SEED_DIR, exist_ok=True)
    total = SIZE_MB * 1024 * 1024
    if os.path.exists(PAYLOAD) and os.path.getsize(PAYLOAD) == total:
        return
    with open(PAYLOAD, "wb") as f:
        remaining = total
        seed = b"noadstv-pytorrent-seed"
        counter = 0
        while remaining > 0:
            chunk = hashlib.sha256(seed + counter.to_bytes(8, "big")).digest() * 4096
            chunk = chunk[:min(len(chunk), remaining)]
            f.write(chunk)
            remaining -= len(chunk)
            counter += 1


def make_torrent(announce):
    with open(PAYLOAD, "rb") as f:
        data = f.read()
    pieces = b"".join(
        hashlib.sha1(data[i:i + PIECE_LEN]).digest()
        for i in range(0, len(data), PIECE_LEN)
    )
    info = {
        b"name": os.path.basename(PAYLOAD).encode(),
        b"piece length": PIECE_LEN,
        b"length": len(data),
        b"pieces": pieces,
    }
    torrent = {b"announce": announce.encode(), b"info": info}
    with open(TORRENT, "wb") as f:
        f.write(bencodepy.encode(torrent))
    return hashlib.sha1(bencodepy.encode(info)).digest(), data


def read_exact(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("peer closed")
        out += chunk
    return out


def send_msg(sock, msg_id=None, payload=b""):
    if msg_id is None:
        sock.sendall(struct.pack(">I", 0))
        return
    body = bytes([msg_id]) + payload
    sock.sendall(struct.pack(">I", len(body)) + body)


class TinySeeder:
    """Very small seeder: one torrent, full data, no encryption, no upload limits."""

    def __init__(self, info_hash, data, piece_length):
        self.info_hash = info_hash
        self.data = data
        self.piece_length = piece_length
        self.total_pieces = (len(data) + piece_length - 1) // piece_length
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def _accept_loop(self):
        self.sock.settimeout(1.0)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            threading.Thread(target=self._serve_peer, args=(conn,), daemon=True).start()

    def _serve_peer(self, conn):
        try:
            conn.settimeout(20)
            hs = read_exact(conn, 68)
            if hs[28:48] != self.info_hash:
                return
            # reply with same handshake
            peer_id = b"-TS0001-" + os.urandom(12)
            conn.sendall(b"\x13BitTorrent protocol" + b"\x00" * 8 + self.info_hash + peer_id)

            # send bitfield (all pieces)
            bitfield = bytearray((self.total_pieces + 7) // 8)
            for i in range(self.total_pieces):
                bitfield[i // 8] |= 1 << (7 - (i % 8))
            send_msg(conn, 5, bytes(bitfield))
            send_msg(conn, 1)  # unchoke

            while not self.stop.is_set():
                header = read_exact(conn, 4)
                length = struct.unpack(">I", header)[0]
                if length == 0:
                    continue
                payload = read_exact(conn, length)
                msg_id = payload[0]
                body = payload[1:]
                if msg_id == 2:  # interested
                    send_msg(conn, 1)
                elif msg_id == 6:  # request
                    index, begin, req_len = struct.unpack(">III", body[:12])
                    start = index * self.piece_length + begin
                    end = min(start + req_len, len(self.data))
                    block = self.data[start:end]
                    send_msg(conn, 7, struct.pack(">II", index, begin) + block)
                elif msg_id in (0, 3, 4, 5, 8):
                    pass
                # ignore others
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def http_range(url, start, length, timeout=120):
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start + length - 1}"})
    began = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = resp.status
        content_range = resp.headers.get("Content-Range")
        data = resp.read()
        return status, content_range, data, time.time() - began


def wait_for(predicate, timeout, what):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.2)
    raise TimeoutError(what)


def main():
    os.makedirs(WORK, exist_ok=True)
    make_payload()
    tracker = TrackerServer(port=0).start()
    log(f"tracker {tracker.announce_url}")
    info_hash, data = make_torrent(tracker.announce_url)
    seeder = TinySeeder(info_hash, data, PIECE_LEN).start()
    log(f"seeder on 127.0.0.1:{seeder.port}")

    downloads = os.path.join(ROOT, "downloads", os.path.basename(PAYLOAD))
    shutil.rmtree(downloads, ignore_errors=True)

    handler = TorrentHandler(TORRENT)
    # Pin to our local seeder and local tracker.
    handler.start(peers=[("127.0.0.1", seeder.port)])

    server = TorrentStreamServer(handler, port=0).start()
    url = server.url()
    log(f"stream url {url}")
    size = len(data)
    total = handler.pm.total_pieces
    failures = []

    def check(name, ok, detail=""):
        print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""), flush=True)
        if not ok:
            failures.append(name)

    # seek to middle first
    mid = size // 2
    mid = (mid // PIECE_LEN) * PIECE_LEN
    status, cr, body, elapsed = http_range(url, mid, 512 * 1024, timeout=60)
    verified = handler.pm.verified_count()
    check("mid seek 206", status == 206, f"status={status}")
    check("mid seek range", cr == f"bytes {mid}-{mid + 512*1024 - 1}/{size}", str(cr))
    check("mid seek bytes", body == data[mid:mid + 512 * 1024])
    check("seek before full download", verified < total, f"verified={verified}/{total} elapsed={elapsed:.2f}s")

    # tail
    tail_start = size - 256 * 1024
    status, cr, body, _ = http_range(url, tail_start, 128 * 1024, timeout=60)
    check("tail seek 206", status == 206)
    check("tail bytes", body == data[tail_start:tail_start + 128 * 1024])

    # start
    status, cr, body, _ = http_range(url, 0, 1024 * 1024, timeout=120)
    check("start bytes", body == data[:1024 * 1024], f"status={status}")

    # wait for completion
    ok = handler.wait_for_complete(timeout=180)
    check("download completes", ok, f"verified={handler.pm.verified_count()}/{total}")

    # verify file on disk
    with open(os.path.join(downloads, os.path.basename(PAYLOAD)), "rb") as f:
        ondisk = f.read()
    check("file hash matches", hashlib.sha256(ondisk).digest() == hashlib.sha256(data).digest())

    server.stop()
    handler.stop()
    seeder.close()
    tracker.stop()
    print("FAILURES:", failures or "none", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
