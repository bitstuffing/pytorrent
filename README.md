# PyTorrent

A pure-Python BitTorrent engine designed to be embedded into other Python programs.

The project started as a small learning experiment and has been rebuilt into a reusable engine with piece management, peer wire protocol handling, peer discovery, live settings, global and per-torrent rate limits, a multi-torrent manager, magnet-link metadata exchange, and an HTTP Range streaming layer. It uses only Python and a small set of dependencies (`bencodepy`, `requests`, `rich`).

## Goals

- Provide a BitTorrent engine that can be integrated into other Python applications.
- Run several torrents from one process with shared and per-torrent limits.
- Keep the implementation readable and easy to modify.
- Prefer pure-Python components where practical, including the MSE/PE crypto path.
- Keep networking, storage, scheduling, and presentation concerns separate.

## What It Provides

- **Multi-torrent engine**: `TorrentManager` owns many `TorrentHandler` instances, applies queueing for `max_active_downloads`, and exposes one status snapshot for the UI.
- **Live settings**: `Settings` holds rates, connection limits, announce tuning, discovery toggles, paths, streaming, and seeding options. Values can be changed at runtime through the manager.
- **Global and per-torrent rate limits**: a thread-safe token-bucket `RateLimiter` is used for download and upload bytes. A rate of `0` means unlimited.
- **eMule-like terminal UI**: the Rich dashboard shows one compact row per download with a progress bar, global rates, selected-torrent details, and a settings panel.
- **Torrent parsing** from `.torrent` files (single-file and multi-file torrents) and **magnet links** (`magnet:?xt=urn:btih:...`).
- **Magnet metadata exchange (BEP-9)**: fetches the `info` dictionary from peers over the extension protocol (`ut_metadata`), verifies its SHA-1 against the info hash, and then downloads normally.
- **Piece/block engine** with SHA-1 verification, resume via `download.progress`, and contiguous file writes in the download directory.
- **Seek-aware downloading**: `PieceManager.set_cursor_for_byte(...)` prioritizes pieces around a byte offset. The HTTP streaming server uses this so seeks download the requested region first.
- **Peer wire protocol (BEP-3)**: handshake, bitfield, have, interested/not-interested, choke/unchoke, request/piece, and basic seeding of completed pieces.
- **Pipelined block requests** per peer, with a larger in-flight window during endgame. Batch and in-flight sizes come from settings when provided.
- **Peer discovery**:
  - HTTP(S) and UDP trackers from the `.torrent` announce/announce-list plus a configurable tracker list.
  - Dynamic `numwant` and faster re-announces while the swarm is peer-starved, with configurable thresholds and intervals.
  - DHT (BEP-5) over UDP for peer discovery.
  - Local Service Discovery (BEP-14) over multicast on the local network.
  - Peer Exchange (PEX, BEP-10/BEP-11 `ut_pex`) when peers support the extension protocol.
- **Incoming peer connections** (plain BitTorrent handshake) on a configurable TCP port range.
- **Message Stream Encryption / Protocol Encryption (MSE/PE)** for outgoing connections (Diffie-Hellman 768-bit + RC4, pure Python), with fallback to the plain handshake.
- **HTTP Range streaming server** (`streaming.py`) that exposes torrent files as seekable HTTP endpoints for players such as `ffmpeg` or VLC.
- **CLI** for download-only mode, local HTTP streaming, and multiple torrents.

## Architecture

The engine is organized as a small set of cooperating layers:

| Layer | Module | Responsibility |
|---|---|---|
| Configuration | `config.py` | Default ports, limits, timeouts, and feature toggles. |
| Settings | `settings.py` | Persistent `Settings` dataclass, validation, load/save, and CLI overrides. |
| Rate limiting | `ratelimiter.py` | Thread-safe token-bucket `RateLimiter` for global and per-torrent limits. |
| Handshake | `handshakehandler.py` | Plain handshake and pure-Python MSE/PE. |
| Scheduling | `piecemanager.py` | Piece/block state, verification bookkeeping, and seek-aware request selection. |
| Storage | `storage.py` | Torrent metadata parsing, file mapping, disk I/O, and resume progress. |
| Trackers | `trackerclient.py` | HTTP(S) and UDP announces plus peer-list parsing. |
| Peer session | `peerconnection.py` | One BEP-3 wire-protocol session, including BEP-10/BEP-11 helpers and rate-limit hooks. |
| Discovery | `dht.py`, `lsd.py` | Best-effort DHT and local peer discovery; peers arrive through a callback. |
| Magnet links | `magnet.py`, `metadata.py` | Magnet URI parsing and BEP-9 `ut_metadata` exchange to fetch torrent metadata from peers. |
| Streaming | `streaming.py` | HTTP Range server for seekable media playback. |
| Presentation | `ui.py` | Rich terminal dashboard (compact download rows, details, settings, logs). |
| Coordination | `manager.py` | `TorrentManager` for multiple torrents, queueing, shared limiters, and status snapshots. |
| Single torrent | `torrenthandler.py` | Wires one torrent together and exposes the public engine/CLI API. |

Lower layers do not import the UI. `TorrentHandler` remains the public single-torrent entry point and re-exports `PieceManager`, `PeerConnection`, and `BLOCK_SIZE` for compatibility with existing integrations. `TorrentManager` is the multi-torrent entry point.

## Supported Protocols (Brief)

| Protocol | Role in this project |
|---|---|
| **BEP-3 (BitTorrent wire protocol)** | Core peer communication: handshakes, piece/block exchange, choke/unchoke state, bitfields and haves. |
| **BEP-9 (Metadata exchange)** | Magnet links start from an info hash only; the engine requests the `info` dictionary from peers via `ut_metadata`, checks its SHA-1, and then behaves like a normal torrent. |
| **BEP-5 (DHT)** | UDP distributed hash table used to find peers without relying only on trackers. The implementation is a minimal, best-effort discovery node. |
| **BEP-10 (Extension protocol)** | Negotiates peer extensions after the handshake (`ut_pex` and `ut_metadata` are advertised/supported when enabled). |
| **BEP-11 (PEX / `ut_pex`)** | Exchanges known peer addresses with compatible peers to discover more swarm members. |
| **BEP-14 (Local Service Discovery)** | Multicast announces on the LAN to discover peers running the same torrent locally. |
| **BEP-15 (UDP tracker)** | Best-effort UDP connect/announce requests with compact IPv4 peer lists. |
| **MSE/PE (Message Stream Encryption / Protocol Encryption)** | Obfuscates/encrypts the peer stream for outgoing connections. Implemented with stdlib crypto primitives (SHA-1, RC4, DH 768-bit MODP, MSE prime). |
| **HTTP/UDP tracker announce** | Announces to HTTP(S) and UDP trackers and parses compact/non-compact peer lists. |
| **HTTP Range (streaming layer)** | Serves torrent data over HTTP with `Range` support so media players can seek. |

## Project Layout

- `torrenthandler.py` — single-torrent coordinator (`TorrentHandler`) and CLI entry point.
- `manager.py` — `TorrentManager` for multiple torrents, queueing, shared limiters, and status snapshots.
- `settings.py` — `Settings` dataclass, defaults, validation, load/save, and CLI overrides.
- `ratelimiter.py` — token-bucket `RateLimiter`.
- `piecemanager.py` — `PieceManager` piece/block state and seek-aware request selection.
- `peerconnection.py` — `PeerConnection` peer wire-protocol session.
- `storage.py` — torrent metadata parsing, file storage, and resume progress.
- `trackerclient.py` — HTTP(S)/UDP tracker announce client and peer parsing.
- `handshakehandler.py` — plain handshake and MSE/PE handshake implementation.
- `dht.py` — minimal BEP-5 DHT node for peer discovery.
- `lsd.py` — BEP-14 Local Service Discovery.
- `magnet.py` — magnet URI parsing (`xt`, `dn`, `tr`; hex and base32 info hashes).
- `metadata.py` — BEP-9 `ut_metadata` exchange for fetching torrent metadata from peers.
- `streaming.py` — HTTP Range server for seekable file streaming.
- `ui.py` — Rich terminal dashboard used by the CLI.
- `config.py` — built-in defaults for ports, limits, discovery toggles, and timeouts.
- `tests/` — unit and end-to-end tests (local tracker/peer simulation).

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

### Multiple torrents

```bash
.venv/bin/python torrenthandler.py one.torrent two.torrent three.torrent
```

Each torrent gets its own row in the dashboard. Extra torrents wait in the queue when `max_active_downloads` is reached. Positional arguments can be `.torrent` paths or magnet URIs, in any mix.

### Magnet links

Magnet URIs are accepted anywhere a `.torrent` source is accepted:

```bash
.venv/bin/python torrenthandler.py \
  "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=example&tr=udp%3A%2F%2Ftracker.example%3A80%2Fannounce" \
  other.torrent
```

While the info hash is known but the torrent metadata has not arrived yet, the handler state is `Fetching metadata`. Trackers from the magnet link (plus DHT when enabled) are used to find peers, and the metadata is requested from peers that support BEP-9 `ut_metadata`. Until the metadata arrives, size, downloaded bytes, and piece counts remain zero and the dashboard shows `--` for the unknown size and `-` for pieces. Once metadata arrives it is verified against the info hash, the torrent is initialized, and the download continues normally (resume, streaming, and seeding all work as for `.torrent` files).

Supported magnet parameters:

- `xt` with `urn:btih:` followed by a 40-character hex or 32-character base32 info hash;
- `dn` (display name; used until the torrent metadata provides the real name);
- `tr` (tracker URL; may be repeated);
- unknown parameters are ignored safely.

### Stream over HTTP (Range)

```bash
.venv/bin/python torrenthandler.py example.torrent --port 8000
# Then open:
# http://127.0.0.1:8000/        (selected file)
# http://127.0.0.1:8000/status  (engine status)
# http://127.0.0.1:8000/0       (file by index)
```

With several torrents, the first torrent owns the streaming server and `--file INDEX` selects its file.

### Download only

```bash
.venv/bin/python torrenthandler.py example.torrent --download
```

### CLI flags

```text
--settings PATH          Load and save settings from this JSON file.
--download-rate KBPS     Global download limit in KiB/s (0 = unlimited).
--upload-rate KBPS       Global upload limit in KiB/s (0 = unlimited).
--max-connections N      Maximum total peer connections.
--starved-interval SECS  Re-announce interval while peer-starved.
--numwant N              Peers requested from trackers normally.
--starved-numwant N      Peers requested from trackers when starved.
--save-settings          Save the effective settings after applying overrides.
--download               Download without starting the HTTP stream server.
--port N                 HTTP streaming port.
--file INDEX             File index to stream for the first torrent.
```

CLI overrides are applied to the settings object before the manager starts. `--download-rate` and `--upload-rate` are KiB/s; `0` disables the limit.

### Dashboard keys

When the terminal is interactive, these keys control the dashboard:

| Key | Action |
|---|---|
| `q` | Quit. |
| `j` / `k` or arrows | Select the next/previous download. |
| `d` | Toggle the selected-torrent details panel. |
| `s` | Toggle the settings panel. |
| `p` / `r` | Pause/resume the selected download. |
| `x` | Remove the selected download. |
| `[` / `]` | Set the global download/upload rate in KiB/s. |
| `c` | Set the maximum total connections. |
| `t` | Set the peer-starved re-announce interval in seconds. |

### Programmatic usage (single torrent)

```python
from torrenthandler import TorrentHandler
from streaming import TorrentStreamServer

handler = TorrentHandler("example.torrent")
handler.start()

# Optional: expose the selected file as a seekable HTTP stream.
server = TorrentStreamServer(handler, port=8000).start()
print(server.url())

# Read bytes directly from the engine (blocks until data is available).
data = handler.read_global_range(start=0, end=1024 * 1024)
```

Magnet links use the same entry points:

```python
from torrenthandler import TorrentHandler

handler = TorrentHandler(
    "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"
    "&dn=example&tr=udp%3A%2F%2Ftracker.example%3A80%2Fannounce"
)
handler.start()
# handler.status_snapshot()["downloads"][0]["state"] is "Fetching metadata"
# until the torrent metadata has been fetched from peers.
```

### Programmatic usage (multi-torrent manager)

```python
from manager import TorrentManager

manager = TorrentManager()
download_id = manager.add("example.torrent", paused=False)
magnet_id = manager.add(
    "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"
)
manager.start()

snapshot = manager.status_snapshot()
manager.set_setting("download_rate_limit_kbps", 2048)
manager.save_settings()

manager.wait()
manager.stop()
```

`TorrentManager.add()` accepts `.torrent` paths and magnet URIs alike; the UI and streaming layers work with either source once metadata is available.

`TorrentManager.status_snapshot()` returns the stable UI schema:

```python
{
    "schema": 1,
    "global": {
        "download_rate": 0, "upload_rate": 0,
        "downloaded": 0, "uploaded": 0,
        "active": 1, "total": 1, "elapsed_seconds": 0.0,
    },
    "downloads": [
        {
            "id": "...", "name": "...", "state": "Downloading",
            "progress": 0.0, "downloaded": 0, "size": 0,
            "download_rate": 0, "upload_rate": 0, "peers": 0,
            "eta_seconds": None, "pieces": "0/0", "mse": "0/0",
            "plain": "0/0", "error": None, "selected": True,
        }
    ],
    "settings": {},
    "selected_id": "...",
}
```

`Dashboard.set_status_provider(provider)` accepts either a Rich renderable or this dictionary. Interactive commands (`pause`, `resume`, `remove`, `set_download_rate`, `set_upload_rate`, `set_max_connections`, `set_starved_interval`, and selection/navigation commands) are delivered through `set_command_handler(handler)`; non-interactive runs simply do not receive key input.

For magnet links, the snapshot entry starts with `"state": "Fetching metadata"`; `name` is the `dn` value when present or the info hash until the metadata resolves, and `size`/`pieces` remain `0`/`0/0` until known. The dashboard renders that state cleanly (`--` for the unknown size, `-` for pieces), and the entry switches to the normal states once metadata has been fetched.

## Settings

`Settings` lives in `settings.py` and is stored as JSON (`pytorrent-settings.json` by default). Unknown keys are ignored when loading. The main keys and defaults are:

| Key | Default | Meaning |
|---|---|---|
| `download_rate_limit_kbps` | `0` | Global download limit in KiB/s (`0` = unlimited). |
| `upload_rate_limit_kbps` | `0` | Global upload limit in KiB/s (`0` = unlimited). |
| `max_connections_per_torrent` | `30` | Peer connection cap per torrent. |
| `max_total_connections` | `120` | Peer connection cap for the whole process. |
| `max_peers_per_torrent` | `80` | Known peers kept per torrent. |
| `max_active_downloads` | `4` | Torrents downloading at the same time; the rest queue. |
| `tracker_reannounce_interval` | `30` | Re-announce interval while peer-starved (seconds). |
| `tracker_min_interval` | `60` | Lower bound for tracker intervals. |
| `tracker_max_interval` | `1800` | Upper bound for tracker intervals. |
| `starved_peer_threshold` | `3` | Active-peer count below which the swarm is starved. |
| `numwant_normal` | `80` | Peers requested from trackers normally. |
| `numwant_starved` | `100` | Peers requested while starved. |
| `request_batch` | `12` | Block requests issued per peer batch. |
| `max_inflight` | `48` | In-flight block requests per peer. |
| `max_inflight_endgame` | `96` | In-flight block requests during endgame. |
| `piece_window` | `256` | Pieces inspected ahead of the cursor. |
| `peer_idle_drop` | `90` | Seconds before an idle peer is dropped. |
| `connection_timeout` | `15` | TCP connect timeout in seconds. |
| `enable_dht` | `True` | Enable DHT discovery. |
| `enable_lsd` | `True` | Enable local service discovery. |
| `enable_pex` | `True` | Enable peer exchange. |
| `enable_encrypted` | `True` | Try MSE/PE for outgoing peers. |
| `enable_plain` | `True` | Allow plain handshakes. |
| `log_mse_errors` | `False` | Log verbose MSE handshake diagnostics. |
| `download_path` | `./downloads/` | Download root directory. |
| `server_port` | `8000` | Default HTTP streaming port. |
| `stream_chunk_size` | `524288` | HTTP streaming chunk size in bytes. |
| `stream_read_timeout` | `120` | Streaming read timeout in seconds. |
| `stream_prebuffer_timeout` | `60` | Wait for the first piece before streaming. |
| `config_path` | `pytorrent-settings.json` | Default settings file. |
| `ratio_limit` | `0` | Seeding ratio limit (`0` = unlimited). |
| `seed_time_limit` | `0` | Seeding time limit in seconds (`0` = unlimited). |

`Settings` provides `to_dict()`, `from_dict()`, `load(path)`, `save(path)`, and `validate()`/`clamp()`. Numeric strings are accepted where reasonable.

## Configuration Compatibility

`config.py` still provides built-in defaults so existing integrations keep working. When a `Settings` object is supplied, the protocol modules use it first and fall back to `config.py` for values not present. Legacy options include:

- `DOWNLOAD_PATH`, `TORRENT_PORT_RANGE`, `MAX_WORKERS`
- `ENABLE_DHT`, `ENABLE_LSD`, `ENABLE_PEX`, `ENABLE_ENCRYPTED`, `ENABLE_PLAIN`
- `LOG_MSE_ERRORS`
- `REQUEST_BATCH`, `MAX_INFLIGHT`, `MAX_INFLIGHT_ENDGAME`, `PIECE_WINDOW`
- `PEER_IDLE_DROP`, `MAX_TIMEOUT_PER_CONNECTION`
- `STREAM_CHUNK_SIZE`, `STREAM_READ_TIMEOUT`, `STREAM_PREBUFFER_TIMEOUT`
- `DHT_BOOTSTRAP`, `LSD_GROUP`, `LSD_PORT`, `TRACKERS_URL`

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
.venv/bin/python tests/e2e_pure.py
```

`tests/e2e_pure.py` runs an in-process seeder, tracker, downloader, and HTTP Range server. `tests/e2e_local.py` is an optional local test that uses `transmission-create` and `webtorrent-cli`.

## Limitations

- UDP tracker support is best-effort (compact IPv4 peers; no scrape/auth extensions).
- DHT/LSD/PEX are best-effort and cannot recover a dead or firewalled swarm.
- Magnet metadata fetching requires at least one reachable peer that supports BEP-9 `ut_metadata`; links without `tr` parameters rely on DHT (enable DHT) to find peers.
- MSE/PE is best-effort; many peers fall back to plain. Incoming connections accept plain handshakes.
- No uTP (BEP-29); TCP peers only.
- Learning/integration project; not hardened for production use.

## License

GPLv3.
