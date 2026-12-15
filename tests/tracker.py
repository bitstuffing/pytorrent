"""Minimal HTTP BitTorrent tracker, used by the local end-to-end tests.

    python tests/tracker.py --port 6969

Supports the subset of the announce protocol the client uses: compact peer
lists, ``started``/``stopped``/``completed`` events and per-info-hash peer
bookkeeping.
"""

import argparse
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_to_bytes, urlparse


def bencode(value):
    if isinstance(value, int):
        return b"i" + str(value).encode() + b"e"
    if isinstance(value, bytes):
        return str(len(value)).encode() + b":" + value
    if isinstance(value, str):
        return bencode(value.encode())
    if isinstance(value, list):
        return b"l" + b"".join(bencode(v) for v in value) + b"e"
    if isinstance(value, dict):
        out = b"d"
        for key in sorted(value):
            out += bencode(key) + bencode(value[key])
        return out + b"e"
    raise TypeError(type(value))


def parse_query(query):
    fields = {}
    for part in query.split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        fields.setdefault(key, []).append(unquote_to_bytes(value.replace("+", " ")))
    return fields


class TrackerState:
    def __init__(self, ttl=180):
        self.lock = threading.Lock()
        self.ttl = ttl
        self.torrents = {}  # info_hash -> {peer_id: (ip, port, last_seen)}
        self.completed = {}

    def announce(self, info_hash, peer_id, ip, port, event):
        now = time.time()
        with self.lock:
            peers = self.torrents.setdefault(info_hash, {})
            if event == b"stopped":
                peers.pop(peer_id, None)
            else:
                peers[peer_id] = (ip, port, now)
            if event == b"completed":
                self.completed[info_hash] = self.completed.get(info_hash, 0) + 1
            # drop stale peers
            for key in [k for k, v in peers.items() if now - v[2] > self.ttl]:
                peers.pop(key, None)
            others = [
                (p[0], p[1]) for k, p in peers.items() if k != peer_id
            ]
            return others, len(peers)


class TrackerServer:
    def __init__(self, host="127.0.0.1", port=6969):
        self.state = TrackerState()
        self.httpd = ThreadingHTTPServer((host, port), self._handler())
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self._thread = None

    def _handler(self):
        state = self.state

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                parsed = urlparse(self.path)
                if parsed.path != "/announce":
                    self.send_error(404)
                    return
                fields = parse_query(parsed.query)
                info_hash = (fields.get("info_hash") or [b""])[0]
                peer_id = (fields.get("peer_id") or [b""])[0]
                if not info_hash or not peer_id:
                    self.send_error(400, "missing info_hash/peer_id")
                    return
                port = int((fields.get("port") or [b"0"])[0] or 0)
                event = (fields.get("event") or [b""])[0]
                compact = (fields.get("compact") or [b"0"])[0] == b"1"
                ip = self.client_address[0]
                peers, _count = state.announce(
                    info_hash, peer_id, ip, port, event
                )
                if compact:
                    blob = b"".join(
                        socket.inet_aton(p[0]) + int(p[1]).to_bytes(2, "big")
                        for p in peers
                    )
                    body = bencode(
                        {"interval": 5, "min interval": 2, "peers": blob}
                    )
                else:
                    body = bencode(
                        {
                            "interval": 5,
                            "min interval": 2,
                            "peers": [
                                {"ip": p[0], "port": int(p[1])} for p in peers
                            ],
                        }
                    )
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler

    def start(self):
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def announce_url(self):
        return f"http://127.0.0.1:{self.port}/announce"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=6969)
    args = parser.parse_args()
    server = TrackerServer(port=args.port).start()
    print(server.announce_url, flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
