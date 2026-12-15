"""Local end-to-end test: tracker + webtorrent seeder + our client + HTTP server.

    ./.venv/bin/python tests/e2e_local.py --size-mb 120

Everything runs on 127.0.0.1.  The seeder's upload is throttled so the test can
prove that a seek to the middle of the file is served before the whole torrent
has been downloaded.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import threading
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import config  # noqa: E402
from streaming import TorrentStreamServer  # noqa: E402
from torrenthandler import TorrentHandler  # noqa: E402
from tracker import TrackerServer  # noqa: E402

WORK = os.path.join(ROOT, ".e2e")
SEED = os.path.join(WORK, "seed")
PAYLOAD = os.path.join(SEED, "payload.bin")
TORRENT = os.path.join(WORK, "payload.torrent")
PIECE_KIB = 256
UPLOAD_LIMIT_KB = 1500
TORRENT_PORT = 51413


def log(msg):
    print(f"[e2e] {msg}", flush=True)


def ensure_payload(size_mb):
    os.makedirs(SEED, exist_ok=True)
    if os.path.exists(PAYLOAD) and os.path.getsize(PAYLOAD) == size_mb * 1024 * 1024:
        return
    log(f"creating {size_mb} MiB payload")
    with open(PAYLOAD, "wb") as f:
        for _ in range(size_mb):
            f.write(os.urandom(1024 * 1024))


def make_torrent(announce):
    if os.path.exists(TORRENT):
        os.remove(TORRENT)
    subprocess.run(
        [
            "transmission-create",
            "-o", TORRENT,
            "-s", str(PIECE_KIB),
            "-t", announce,
            "--anonymize",
            PAYLOAD,
        ],
        check=True,
        capture_output=True,
    )


def start_seeder():
    cmd = [
        "npx", "--yes", "webtorrent-cli", "seed", TORRENT,
        "--announce", TRACKER.announce_url,
        "--torrent-port", str(TORRENT_PORT),
        "--upload-limit", str(UPLOAD_LIMIT_KB),
        "--quiet",
    ]
    log("starting webtorrent seeder (this may download the CLI first)")
    proc = subprocess.Popen(
        cmd, cwd=SEED, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )

    def reader():
        for line in proc.stdout:
            print("[seeder] " + line.rstrip(), flush=True)

    threading.Thread(target=reader, daemon=True).start()
    return proc


def wait_for(predicate, timeout, interval=0.25, what="condition"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise TimeoutError(f"timeout waiting for {what}")


def http_range(url, start, length, timeout=120):
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start + length - 1}"})
    began = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = resp.status
        content_range = resp.headers.get("Content-Range")
        first = resp.read(1)
        first_at = time.time() - began
        rest = resp.read()
    return status, content_range, first + rest, first_at, time.time() - began


def expected_slice(start, length):
    with open(PAYLOAD, "rb") as f:
        f.seek(start)
        return f.read(length)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-mb", type=int, default=120)
    parser.add_argument("--fresh", action="store_true", default=True)
    args = parser.parse_args()

    global TRACKER
    os.makedirs(WORK, exist_ok=True)
    ensure_payload(args.size_mb)

    TRACKER = TrackerServer(port=0).start()
    log(f"tracker at {TRACKER.announce_url}")
    make_torrent(TRACKER.announce_url)

    seeder = start_seeder()
    try:
        wait_for(
            lambda: TRACKER.state.torrents and any(
                peers for peers in TRACKER.state.torrents.values()
            ),
            90,
            what="seeder announce",
        )
        seeder_peers = [p for peers in TRACKER.state.torrents.values() for p in peers.values()]
        log(f"seeder registered: {seeder_peers}")
        assert seeder_peers, "seeder did not announce"

        downloads = os.path.join(ROOT, "downloads", os.path.basename(PAYLOAD))
        if args.fresh and os.path.isdir(downloads):
            shutil.rmtree(downloads)
        shutil.rmtree(downloads, ignore_errors=True)

        handler = TorrentHandler(TORRENT)
        handler.start()
        wait_for(lambda: handler.peers, 60, what="peers connected")
        log(f"connected peers: {len(handler.peers)}")

        server = TorrentStreamServer(handler, port=0).start()
        url = server.url()
        log(f"streaming: {url}")
        size = handler.torrent_info["files"][server.file_index]["length"]
        total_pieces = handler.pm.total_pieces

        failures = []

        def check(name, ok, detail=""):
            print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""), flush=True)
            if not ok:
                failures.append(name)

        # --- seek to the middle first -------------------------------------
        mid = (size // 2) // PIECE_KIB * PIECE_KIB + 5 * PIECE_KIB
        length = 256 * 1024
        status, content_range, body, first_at, elapsed = http_range(url, mid, length)
        verified = handler.pm.verified_count()
        check("mid-file seek returns 206", status == 206, f"status={status}")
        check(
            "mid-file Content-Range",
            content_range == f"bytes {mid}-{mid + length - 1}/{size}",
            str(content_range),
        )
        check("mid-file bytes", hashlib.sha256(body).digest() == hashlib.sha256(expected_slice(mid, length)).digest())
        check(
            "seek served before full download",
            verified < total_pieces // 2,
            f"verified={verified}/{total_pieces} first_byte={first_at:.2f}s total={elapsed:.2f}s",
        )

        # --- seek near the end --------------------------------------------
        tail = size - 512 * 1024
        status, content_range, body, first_at, elapsed = http_range(url, tail - 4096, 8192)
        check("tail seek returns 206", status == 206, f"status={status}")
        check("tail seek bytes", body == expected_slice(tail - 4096, 8192))

        # --- sequential start ---------------------------------------------
        status, content_range, body, first_at, elapsed = http_range(url, 0, 1024 * 1024)
        check("start of file", status == 206 and body == expected_slice(0, 1024 * 1024), f"status={status}")

        # --- plain GET (no Range) on a HEAD-like small window -------------
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=30) as resp:
            check(
                "HEAD advertises ranges",
                resp.headers.get("Accept-Ranges") == "bytes"
                and resp.headers.get("Content-Length") == str(size),
                f"len={resp.headers.get('Content-Length')} ranges={resp.headers.get('Accept-Ranges')}",
            )

        # --- invalid range --------------------------------------------------
        try:
            http_range(url, size + 10, 10)
            check("out-of-range rejected", False, "no error")
        except urllib.error.HTTPError as exc:
            check("out-of-range rejected", exc.code == 416, f"code={exc.code}")

        status = urllib.request.urlopen(f"http://127.0.0.1:{server.port}/status", timeout=10)
        log("final status: " + status.read().decode())

        server.stop()
        handler.stop()
        log("FAILURES: " + (", ".join(failures) if failures else "none"))
        return 1 if failures else 0
    finally:
        seeder.terminate()
        try:
            seeder.wait(timeout=10)
        except subprocess.TimeoutExpired:
            seeder.kill()
        TRACKER.stop()


if __name__ == "__main__":
    sys.exit(main())
