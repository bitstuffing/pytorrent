"""Debug helper: connect to the local seeder and log every BitTorrent message."""

import os
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import bencodepy  # noqa: E402

from tracker import TrackerServer  # noqa: E402

WORK = os.path.join(ROOT, ".e2e")
TORRENT = os.path.join(WORK, "payload.torrent")
SEED_PORT = 51413


def dump(prefix, data, limit=48):
    preview = data[:limit].hex()
    print(f"{prefix} ({len(data)} bytes) {preview}", flush=True)


def read_messages(sock, seconds):
    sock.settimeout(1.0)
    deadline = time.time() + seconds
    buffer = b""
    while time.time() < deadline:
        try:
            chunk = sock.recv(65536)
        except Exception:
            continue
        if not chunk:
            print("socket closed", flush=True)
            return
        buffer += chunk
        while len(buffer) >= 4:
            length = struct.unpack(">I", buffer[:4])[0]
            if len(buffer) < 4 + length:
                break
            body = buffer[4:4 + length]
            buffer = buffer[4 + length:]
            if length == 0:
                print("keepalive", flush=True)
                continue
            mid = body[0]
            names = {
                0: "choke", 1: "unchoke", 2: "interested", 3: "not-interested",
                4: "have", 5: "bitfield", 6: "request", 7: "piece",
                8: "cancel", 9: "port", 14: "have-all", 17: "extended",
            }
            name = names.get(mid, f"msg{mid}")
            if mid == 5:
                print(f"<- bitfield {len(body) - 1} bytes", flush=True)
            elif mid in (4,):
                print(f"<- have {struct.unpack('>I', body[1:5])[0]}", flush=True)
            elif mid == 1:
                print("<- unchoke", flush=True)
            else:
                dump(f"<- {name}", body[1:])


def main():
    tracker = TrackerServer(port=0).start()
    print("tracker", tracker.announce_url, flush=True)
    proc = subprocess.Popen(
        [
            "npx", "--yes", "webtorrent-cli", "seed", TORRENT,
            "--announce", tracker.announce_url,
            "--torrent-port", str(SEED_PORT),
            "--upload-limit", "1500",
            "--quiet",
        ],
        cwd=WORK,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    def reader():
        for line in proc.stdout:
            print("seeder:", line.rstrip(), flush=True)

    threading.Thread(target=reader, daemon=True).start()

    deadline = time.time() + 60
    while time.time() < deadline:
        peers = [p for ps in tracker.state.torrents.values() for p in ps.values()]
        if peers:
            print("announced:", peers, flush=True)
            break
        time.sleep(0.5)

    with open(TORRENT, "rb") as f:
        info = bencodepy.decode(f.read())[b"info"]
    import hashlib

    info_hash = hashlib.sha1(bencodepy.encode(info)).digest()

    import socket

    sock = socket.create_connection(("127.0.0.1", SEED_PORT), timeout=10)
    handshake = (
        b"\x19BitTorrent protocol" + b"\x00" * 8 + info_hash +
        b"-PC0001-000000000001"
    )
    sock.sendall(handshake)
    reply = sock.recv(68)
    print("handshake reply", len(reply), flush=True)
    sock.sendall(b"\x00\x00\x00\x01\x02")
    print("sent interested", flush=True)
    read_messages(sock, 15)
    sock.close()
    proc.terminate()
    tracker.stop()


if __name__ == "__main__":
    main()
