"""HTTP(S) and UDP tracker announce client.

Only the announce subset is implemented: compact and dictionary peer lists,
standard ``started``/``stopped``/``completed`` events, and the BEP-15 UDP
handshake.  Tracker failures are best-effort and never stop the engine.
"""

import random
import socket
import struct
import time
from urllib.parse import urlparse

import bencodepy
import requests

import config

DEFAULT_INTERVAL = 1800.0
MIN_INTERVAL = 60
MAX_INTERVAL = 1800
TRACKER_CACHE_TTL = 600.0
TRACKER_LIST_LIMIT = 16
PEER_RESULT_LIMIT = 50
HTTP_TIMEOUT = 15
LIST_TIMEOUT = 10
UDP_TIMEOUT = 4


def parse_peers(field):
    """Decode a tracker ``peers`` field (compact bytes or dict list)."""
    peers = []
    if field is None:
        return peers
    if isinstance(field, list):
        for peer in field:
            ip = peer.get(b"ip", b"").decode("utf-8", "replace")
            port = peer.get(b"port", 0)
            if ip and port:
                peers.append((ip, int(port)))
    elif isinstance(field, bytes):
        for i in range(0, len(field) - 5, 6):
            ip = ".".join(str(b) for b in field[i:i + 4])
            port = int.from_bytes(field[i + 4:i + 6], "big")
            peers.append((ip, port))
    return peers


class TrackerClient:
    """Announces a torrent to its trackers and collects discovered peers."""

    def __init__(self, info_hash, peer_id, listen_port):
        self.info_hash = info_hash
        self.peer_id = peer_id
        self.listen_port = listen_port
        self.interval = DEFAULT_INTERVAL
        self._trackers_cache = []
        self._trackers_ts = 0.0

    def tracker_list(self, torrent_trackers):
        now = time.monotonic()
        if self._trackers_cache and now - self._trackers_ts < TRACKER_CACHE_TTL:
            return self._trackers_cache

        trackers = [
            url for url in torrent_trackers
            if url.startswith(("http://", "https://", "udp://"))
        ]
        try:
            response = requests.get(config.TRACKERS_URL, timeout=LIST_TIMEOUT)
            if response.ok:
                for line in response.text.splitlines():
                    line = line.strip()
                    if line.startswith(("http://", "https://", "udp://")):
                        trackers.append(line)
        except requests.RequestException:
            pass

        seen = set()
        out = []
        for url in trackers:
            if url not in seen:
                seen.add(url)
                out.append(url)
        self._trackers_cache = out
        self._trackers_ts = now
        return out

    def announce(self, torrent_trackers, downloaded, left, uploaded, event=None,
                 numwant=80):
        params = {
            "info_hash": self.info_hash,
            "peer_id": self.peer_id,
            "port": str(self.listen_port),
            "uploaded": str(uploaded),
            "downloaded": str(downloaded),
            "left": str(left),
            "compact": "1",
            "numwant": str(numwant),
        }
        if event:
            params["event"] = event

        peers = set()
        for tracker in self.tracker_list(torrent_trackers)[:TRACKER_LIST_LIMIT]:
            try:
                if tracker.startswith("udp://"):
                    peers.update(self._announce_udp(tracker, params, numwant))
                else:
                    response = requests.get(
                        tracker, params=params, timeout=HTTP_TIMEOUT
                    )
                    if not response.ok:
                        continue
                    data = bencodepy.decode(response.content)
                    peers.update(parse_peers(data.get(b"peers")))
                    interval = data.get(b"interval")
                    if isinstance(interval, int) and interval > 0:
                        # Respect tracker rate limits but keep retrying reasonably often.
                        self.interval = max(
                            MIN_INTERVAL, min(int(interval), MAX_INTERVAL)
                        )
                if len(peers) >= PEER_RESULT_LIMIT:
                    break
            except Exception:
                continue
        return list(peers)

    def _announce_udp(self, tracker_url, params, numwant):
        parsed = urlparse(tracker_url)
        host = parsed.hostname
        port = parsed.port or 6969
        if not host:
            return []
        addr = (socket.gethostbyname(host), port)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(UDP_TIMEOUT)
        try:
            # BEP-15 connect request.
            tx = random.randint(0, 0xFFFFFFFF)
            packet = struct.pack(">QII", 0x41727101980, 0, tx)
            conn_id = None
            for _ in range(2):
                sock.sendto(packet, addr)
                try:
                    data, _ = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                if len(data) < 16:
                    continue
                action, rtx, conn_id = struct.unpack(">IIQ", data[:16])
                if action == 0 and rtx == tx:
                    break
                conn_id = None
            if conn_id is None:
                return []

            # Announce request.
            tx = random.randint(0, 0xFFFFFFFF)
            event_map = {"completed": 1, "started": 2, "stopped": 3}
            ev = event_map.get(params.get("event"), 0)
            key = random.randint(0, 0xFFFFFFFF)
            body = struct.pack(
                ">QII20s20sQQQIIIiH",
                conn_id,
                1,
                tx,
                params["info_hash"],
                params["peer_id"],
                int(params["downloaded"]),
                int(params["left"]),
                int(params["uploaded"]),
                ev,
                0,
                key,
                int(numwant),
                int(params["port"]),
            )
            for _ in range(2):
                sock.sendto(body, addr)
                try:
                    data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                if len(data) < 20:
                    continue
                action, rtx, interval, _leechers, _seeders = struct.unpack(
                    ">IIIII", data[:20]
                )
                if action != 1 or rtx != tx:
                    continue
                if isinstance(interval, int) and interval > 0:
                    self.interval = max(
                        MIN_INTERVAL, min(int(interval), MAX_INTERVAL)
                    )
                peers = []
                payload = data[20:]
                for i in range(0, len(payload) - 5, 6):
                    ip = ".".join(str(b) for b in payload[i:i + 4])
                    peer_port = int.from_bytes(payload[i + 4:i + 6], "big")
                    peers.append((ip, peer_port))
                return peers
            return []
        finally:
            sock.close()
