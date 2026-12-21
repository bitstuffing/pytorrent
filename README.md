# PyTorrent

A pure-Python BitTorrent engine designed to be embedded into other Python programs.

The project started as a small learning experiment and has been rebuilt into a reusable engine with piece management, peer wire protocol handling, peer discovery, live settings, global and per-torrent rate limits, a multi-torrent manager, magnet-link metadata exchange, JSON session persistence, sequential piece selection, basic upload choking with optimistic unchoke rotation, and an HTTP Range streaming layer. It uses only Python and a small set of dependencies (`bencodepy`, `requests`, `rich`).

## Goals

- Provide a BitTorrent engine that can be integrated into other Python applications.
- Run several torrents from one process with shared and per-torrent limits.
- Keep the implementation readable and easy to modify.
- Prefer pure-Python components where practical, including the MSE/PE crypto path.
- Keep networking, storage, scheduling, and presentation concerns separate.

## What It Provides

- **Multi-torrent engine**: `TorrentManager` owns many `TorrentHandler` instances, applies queueing for `max_active_downloads`, enforces global and per-torrent peer connection limits, and exposes one status snapshot for the UI.
- **Runtime management**: torrents can be added (path or magnet), paused, resumed, removed, and switched between streaming and sequential piece order while the engine is running.
- **Session persistence**: `session.py` and the manager can save and load a JSON session containing torrent sources (paths or magnet URIs), selected file index, paused state, sequential flag, and a settings path. The CLI exposes `--session FILE`, `--load-session`, and `--save-session`.
- **Live settings**: `Settings` holds rates, connection limits, announce tuning, discovery toggles, paths, streaming, session, sequential, and seeding options. Values can be changed at runtime through the manager.
- **Global and per-torrent rate limits**: a thread-safe token-bucket `RateLimiter` is used for download and upload bytes. A rate of `0` means unlimited.
- **Connection limits enforced**: `max_total_connections` and `max_connections_per_torrent` reserve/limit outgoing (and incoming) peer sessions, and `max_peers_per_torrent` caps stored peers.
- **Sequential mode**: `PieceManager` supports a linear sequential mode (cursor to end, then from the start, without the default streaming/rarity wrap window), togglable per torrent at runtime or with `--sequential`.
- **Basic upload choking**: upload slots (`upload_slots`) are given to interested peers, with one optimistic unchoke slot rotated every `optimistic_unchoke_interval` seconds; choked peers are not served piece data.
- **eMule-like terminal UI**: the Rich dashboard shows one compact row per download with a progress bar, global rates, selected-torrent details, a settings/limits panel, a help overlay, and key commands for adding sources, toggling sequential mode, saving the session, and pausing/resuming.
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
| Session | `session.py` | JSON session file load/save/normalization (torrent sources, paused/sequential flags, file index, settings path). |
| Rate limiting | `ratelimiter.py` | Thread-safe token-bucket `RateLimiter` for global and per-torrent limits. |
| Handshake | `handshakehandler.py` | Plain handshake and pure-Python MSE/PE. |
| Scheduling | `piecemanager.py` | Piece/block state, verification bookkeeping, seek-aware streaming selection, and optional linear sequential selection. |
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
| **BEP-29 (uTP)** | `utp.py` implements uTP packet codec, selective ACK, SYN/STATE/DATA/FIN/RESET state machine, RTT/timeout/retransmit, LEDBAT-style window control, a socket-like adapter, and opt-in outgoing uTP connection fallback (`enable_utp`). |
| **BEP-52 (BitTorrent v2 / hybrid)** | Parses v2/hybrid `.torrent` metadata (file tree, SHA-256 info hash, piece layers), validates piece layers, builds linear SHA-256 piece hashes, verifies v2 pieces, accepts `urn:btmh:` magnets, advertises v2 support in the handshake, and handles `hash request` / `hashes` / `hash reject` messages. |
| **HTTP/UDP tracker announce** | Announces to HTTP(S) and UDP trackers and parses compact/non-compact peer lists. |
| **HTTP Range (streaming layer)** | Serves torrent data over HTTP with `Range` support so media players can seek. |

## Project Layout

- `torrenthandler.py` — single-torrent coordinator (`TorrentHandler`) and CLI entry point.
- `manager.py` — `TorrentManager` for multiple torrents, queueing, shared limiters, and status snapshots.
- `settings.py` — `Settings` dataclass, defaults, validation, load/save, and CLI overrides.
- `session.py` — JSON session persistence (`load_session`, `save_session`, normalization helpers).
- `ratelimiter.py` — token-bucket `RateLimiter`.
- `piecemanager.py` — `PieceManager` piece/block state and seek-aware request selection.
- `peerconnection.py` — `PeerConnection` peer wire-protocol session.
- `storage.py` — torrent metadata parsing, file storage, and resume progress.
- `trackerclient.py` — HTTP(S)/UDP tracker announce client and peer parsing.
- `handshakehandler.py` — plain handshake and MSE/PE handshake implementation.
- `utp.py` — BEP-29 uTP packet codec, connection state machine, and LEDBAT-style window control primitives.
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

### Sessions and resume

```bash
# Restore torrents and per-torrent state from a session file:
.venv/bin/python torrenthandler.py --session my-session.json --load-session

# Remember the session when exiting (or save it at runtime with the `w` key):
.venv/bin/python torrenthandler.py example.torrent --session my-session.json --save-session
```

A session is a small JSON document with schema `1`:

```json
{
  "schema": 1,
  "settings_path": "pytorrent-settings.json",
  "torrents": [
    {
      "source": "example.torrent",
      "paused": false,
      "sequential": true,
      "file_index": 0,
      "download_only": false
    }
  ]
}
```

`source` may be a local `.torrent` path or a `magnet:?xt=...` URI. `settings_path` records the settings file associated with the session; use `--settings PATH` to load or save a specific settings file. Missing files and unusable session entries are skipped without aborting the whole session. The `w` dashboard key saves the current session and settings at runtime.

### Sequential mode

`--sequential` enables linear piece selection for the torrents started from the command line. In sequential mode `PieceManager` walks from the current cursor to the end of the torrent and then covers the pieces before the cursor, instead of using the default streaming window and rarity ordering. Per-torrent sequential mode can be toggled at runtime from the dashboard with `o` (or programmatically through the manager/handler), and the current mode is shown in the details panel.

### Runtime management

The dashboard emits commands for adding a source (path or magnet URI), pausing/resuming, removing, toggling sequential mode, and saving the session/settings. `TorrentManager` exposes matching runtime operations: `add(..., sequential=None)`, `pause(...)`, `resume(...)`, `remove(...)`, `set_sequential(id=None, enabled=True)`, `toggle_sequential(id=None)`, `save_session(path=None)`, and `load_session(path=None)`; see the programmatic usage section below.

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
--sequential             Enable linear sequential piece selection.
--session PATH           Session JSON file used with --load-session/--save-session.
--load-session           Load torrents and state from the session file.
--save-session           Save the current session on exit.
```

CLI overrides are applied to the settings object before the manager starts. `--download-rate` and `--upload-rate` are KiB/s; `0` disables the limit. `--session` defaults to `pytorrent-session.json` for session load/save unless another path is supplied.

### Dashboard keys

When the terminal is interactive, these keys control the dashboard:

| Key | Action |
|---|---|
| `q` | Quit. |
| `h` | Toggle the full help overlay. |
| `j` / `k` or arrows | Select the next/previous download. |
| `d` | Toggle the selected-torrent details panel. |
| `s` | Toggle the settings and limits panel. |
| `a` | Add a torrent path or magnet URI at runtime (prompts for the source). |
| `o` | Toggle sequential piece order for the selected download. |
| `w` | Save the session and current settings. |
| `space` | Pause/resume the selected download. |
| `p` / `r` | Pause/resume the selected download. |
| `x` | Remove the selected download. |
| `[` / `]` | Set the global download/upload rate in KiB/s. |
| `c` | Set the maximum total connections. |
| `t` | Set the peer-starved re-announce interval in seconds. |

The details panel shows the selected torrent's piece-order mode (from the top-level `mode`/`modes` snapshot fields, for example `Streaming` or `Sequential`), sequential state, and share ratio (`ratio`); the settings panel summarises rate limits, ratio/seed limits, connection limits, and the fields from the settings snapshot. On non-interactive stdin the dashboard still renders, but no key reader is started and commands are never requested from the terminal.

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
manager.set_setting("ratio_limit", 1.5)
manager.save_settings()

# Runtime management:
manager.pause(download_id)
manager.resume(download_id)
manager.set_sequential(download_id, True)
manager.toggle_sequential(download_id)
added_id = manager.add("magnet:?xt=urn:btih:...", sequential=True)
manager.save_session()
manager.wait()
manager.stop()
```

`TorrentManager.add()` accepts `.torrent` paths and magnet URIs alike; the UI and streaming layers work with either source once metadata is available. Runtime operations (`pause`, `resume`, `remove`, `set_sequential`, `toggle_sequential`, and adding new sources) keep queueing and connection limits up to date. `save_session(path=None)` stores the current session, and `load_session(path=None)`/the session module can restore it on the next run.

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
            "sequential": False, "mode": "Streaming", "ratio": 0.0,
        }
    ],
    "settings": {},
    "selected_id": "...",
    "sequential": False,
    "mode": "Streaming",
    "modes": {"...": "Streaming"},
    "ratio": 0.0,
    "session_path": "pytorrent-session.json",
    "connections": 0,
}
```

The top-level `sequential`, `mode`, and `ratio` describe the selected torrent's piece-order mode and the aggregate share ratio; `modes` maps each torrent id to its mode label, `session_path` records the session file, and `connections` is the manager's active connection count. The `global` key set is unchanged from schema `1`. Each download entry keeps its schema `1` keys and may add `sequential` (bool), `mode` (`Streaming` or `Sequential`), and `ratio` (uploaded/downloaded, or `0.0`). The dashboard prefers the top-level mode/ratio/session fields and falls back to the per-download fields, so snapshots from either engine version render correctly. The settings panel summarises limits (`download_rate_limit_kbps`, `upload_rate_limit_kbps`, `ratio_limit`, `seed_time_limit`, `max_total_connections`, `max_connections_per_torrent`, `upload_slots`, `optimistic_unchoke_interval`) when present in the snapshot.

`Dashboard.set_status_provider(provider)` accepts either a Rich renderable or this dictionary. Interactive commands (`quit`, `toggle_details`, `toggle_settings`, `toggle_help`, `add`, `add_source`, `toggle_sequential`, `save_session`, `save_settings`, `pause`, `resume`, `remove`, `set_download_rate`, `set_upload_rate`, `set_max_connections`, `set_starved_interval`, and selection/navigation commands) are delivered through `set_command_handler(handler)`; non-interactive runs simply do not receive key input. The `a` key prompts for a source on an interactive terminal when the handler requires an explicit `add` payload.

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
| `session_path` | `pytorrent-session.json` | Default session JSON file used by the CLI. |
| `sequential` | `False` | Default sequential piece selection for new torrents. |
| `upload_slots` | `4` | Interested peers unchoked per choke round. |
| `optimistic_unchoke_interval` | `30` | Seconds between optimistic unchoke slot rotations. |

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
- uTP (BEP-29) has a real protocol implementation (packets, SACK, SYN/ACK/FIN/RESET, retransmit/timeout, LEDBAT-style windowing), opt-in outgoing transport fallback (`enable_utp`), and a shared manager-level UDP listener that demuxes incoming uTP connections by connection id and routes handshakes to the matching torrent. TCP remains the default and most tested path.
- BitTorrent v2 / hybrid metadata parsing, piece-layer/root validation, SHA-256 merkle piece verification, hybrid dual-hash verification (v1 + v2 when available), hash request/hashes/hash reject handling, and v2 info-hash acceptance in handshakes are implemented. Proof exchange is best-effort (responds when data/proofs are available; validates received proofs); full swarm interop depends on peer support.
- Upload choking is a basic slot/optimistic-unchoke policy, not a tit-for-tat algorithm with long-term reputation.
- Learning/integration project; not hardened for production use.

## License

GPLv3.
