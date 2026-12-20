"""BEP-14 local peer discovery over multicast.

The node announces the torrent on the LAN multicast group and reports peers
seen for the same info hash.  Multicast is often blocked, so every failure is
silently ignored.
"""

import os
import socket
import struct
import threading
import time

import config


class LocalPeerDiscovery:
    def __init__(self, info_hash, port, on_peers, console=None):
        self.info_hash = info_hash
        self.port = port
        self.on_peers = on_peers
        self.console = console
        self.group = config.LSD_GROUP
        self.lsd_port = config.LSD_PORT
        self.cookie = os.urandom(8).hex().encode("ascii")
        self.sock = None
        self.stop_event = threading.Event()
        self.thread = None
        self._last_announce = 0.0

    # -- lifecycle -------------------------------------------------------
    def start(self):
        try:
            sock = socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP
            )
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            except OSError:
                pass
            sock.bind(("", self.lsd_port))
            membership = struct.pack(
                "4s4s",
                socket.inet_aton(self.group),
                socket.inet_aton("0.0.0.0"),
            )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            sock.settimeout(1.0)
            self.sock = sock
        except OSError:
            self.sock = None
            return self

        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        self.announce()
        self._log(f"[cyan]LSD active on {self.group}:{self.lsd_port}[/]")
        return self

    def stop(self):
        self.stop_event.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _log(self, message):
        if self.console is not None:
            try:
                self.console.log(message)
            except Exception:
                pass

    # -- announce / receive ----------------------------------------------
    def announce(self):
        sock = self.sock
        if sock is None:
            return
        self._last_announce = time.monotonic()
        message = (
            "BT-SEARCH * HTTP/1.1\r\n"
            f"Host: {self.group}:{self.lsd_port}\r\n"
            f"Port: {self.port}\r\n"
            f"Infohash: {self.info_hash.hex()}\r\n"
            f"Cookie: {self.cookie.decode('ascii')}\r\n"
            "\r\n"
        ).encode("ascii")
        try:
            sock.sendto(message, (self.group, self.lsd_port))
        except OSError:
            pass

    def _loop(self):
        while not self.stop_event.is_set():
            sock = self.sock
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                if time.monotonic() - self._last_announce > 300:
                    self.announce()
                continue
            except OSError:
                break
            try:
                self._handle(data, addr)
            except Exception:
                continue

    def _handle(self, data, addr):
        text = data.decode("utf-8", "replace")
        headers = {}
        for line in text.split("\r\n"):
            if ":" in line:
                key, _, value = line.partition(":")
                headers[key.strip().lower()] = value.strip()
        if headers.get("infohash", "").lower() != self.info_hash.hex():
            return
        if headers.get("cookie", "").encode("ascii", "ignore") == self.cookie:
            return
        try:
            port = int(headers.get("port", "0"))
        except ValueError:
            return
        if port:
            try:
                self.on_peers([(addr[0], port)])
            except Exception:
                pass
