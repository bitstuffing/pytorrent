# PyTorrent

A pure-Python BitTorrent engine designed to be embedded into other Python programs.

The project started as a small learning experiment and has been rebuilt into a reusable engine with piece management, peer wire protocol handling, peer discovery, and an HTTP Range streaming layer. It uses only Python and a small set of dependencies (`bencodepy`, `requests`, `rich`).

## Goals

- Provide a BitTorrent engine that can be integrated into other Python applications.
- Keep the implementation readable and easy to modify.
- Prefer pure-Python components where practical, including the MSE/PE crypto path.
- Keep networking, storage, scheduling, and presentation concerns separate.

## What It Provides

- **Torrent parsing** from `.torrent` files (single-file and multi-file torrents).
- **Piece/block engine** with SHA-1 verification, resume via `download.progress`, and contiguous file writes in the download directory.
- **Seek-aware downloading**: `PieceManager.set_cursor_for_byte(...)` prioritizes pieces around a byte offset. The HTTP streaming server uses this so seeks download the requested region first.
- **Peer wire protocol (BEP-3)**: handshake, bitfield, have, interested/not-interested, choke/unchoke, request/piece, and basic seeding of completed pieces.
- **Pipelined block requests** per peer, with a larger in-flight window during endgame.
- **Peer discovery**:
  - HTTP(S) and UDP trackers from the `.torrent` announce/announce-list plus a configurable tracker list.
  - Dynamic `numwant` and faster re-announces while the swarm is peer-starved.
  - DHT (BEP-5) over UDP for peer discovery.
  - Local Service Discovery (BEP-14) over multicast on the local network.
  - Peer Exchange (PEX, BEP-10/BEP-11 `ut_pex`) when peers support the extension protocol.
- **Incoming peer connections** (plain BitTorrent handshake) on a configurable TCP port range.
- **Message Stream Encryption / Protocol Encryption (MSE/PE)** for outgoing connections (Diffie-Hellman 768-bit + RC4, pure Python), with fallback to the plain handshake.
- **HTTP Range streaming server** (`streaming.py`) that exposes torrent files as seekable HTTP endpoints for players such as `ffmpeg` or VLC.
- **Simple CLI** for download-only mode or local HTTP streaming.

## Architecture

The engine is organized as a small set of cooperating layers:

| Layer | Module | Responsibility |
|---|---|---|
| Configuration | `config.py` | Ports, limits, timeouts, and feature toggles. |
| Handshake | `handshakehandler.py` | Plain handshake and pure-Python MSE/PE. |
| Scheduling | `piecemanager.py` | Piece/block state, verification bookkeeping, and seek-aware request selection. |
| Storage | `storage.py` | Torrent metadata parsing, file mapping, disk I/O, and resume progress. |
| Trackers | `trackerclient.py` | HTTP(S) and UDP announces plus peer-list parsing. |
| Peer session | `peerconnection.py` | One BEP-3 wire-protocol session, including BEP-10/BEP-11 helpers. |
| Discovery | `dht.py`, `lsd.py` | Best-effort DHT and local peer discovery; peers arrive through a callback. |
| Streaming | `streaming.py` | HTTP Range server for seekable media playback. |
| Presentation | `ui.py` | Rich terminal dashboard (status + logs) used by the CLI. |
| Coordination | `torrenthandler.py` | Wires the layers together and exposes the public engine/CLI API. |

Lower layers do not import the coordinator. `TorrentHandler` remains the public entry point, and re-exports `PieceManager`, `PeerConnection`, and `BLOCK_SIZE` for compatibility with existing integrations.

## Supported Protocols (Brief)

| Protocol | Role in this project |
|---|---|
| **BEP-3 (BitTorrent wire protocol)** | Core peer communication: handshakes, piece/block exchange, choke/unchoke state, bitfields and haves. |
| **BEP-5 (DHT)** | UDP distributed hash table used to find peers without relying only on trackers. The implementation is a minimal, best-effort discovery node. |
| **BEP-10 (Extension protocol)** | Negotiates peer extensions after the handshake (`ut_pex` is advertised/supported when enabled). |
| **BEP-11 (PEX / `ut_pex`)** | Exchanges known peer addresses with compatible peers to discover more swarm members. |
| **BEP-14 (Local Service Discovery)** | Multicast announces on the LAN to discover peers running the same torrent locally. |
| **BEP-15 (UDP tracker)** | Best-effort UDP connect/announce requests with compact IPv4 peer lists. |
| **MSE/PE (Message Stream Encryption / Protocol Encryption)** | Obfuscates/encrypts the peer stream for outgoing connections. Implemented with stdlib crypto primitives (SHA-1, RC4, DH 768-bit MODP, MSE prime). |
| **HTTP/UDP tracker announce** | Announces to HTTP(S) and UDP trackers and parses compact/non-compact peer lists. |
| **HTTP Range (streaming layer)** | Serves torrent data over HTTP with `Range` support so media players can seek. |

## Project Layout

- `torrenthandler.py` — public coordinator (`TorrentHandler`) and CLI entry point.
- `piecemanager.py` — `PieceManager` piece/block state and seek-aware request selection.
- `peerconnection.py` — `PeerConnection` peer wire-protocol session.
- `storage.py` — torrent metadata parsing, file storage, and resume progress.
- `trackerclient.py` — HTTP(S)/UDP tracker announce client and peer parsing.
- `handshakehandler.py` — plain handshake and MSE/PE handshake implementation.
- `dht.py` — minimal BEP-5 DHT node for peer discovery.
- `lsd.py` — BEP-14 Local Service Discovery.
- `streaming.py` — HTTP Range server for seekable file streaming.
- `ui.py` — Rich terminal dashboard used by the CLI.
- `config.py` — runtime configuration (ports, limits, discovery toggles, timeouts).
- `tests/` — unit and end-to-end tests (local tracker/peer simulation).

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

### Stream over HTTP (Range)

```bash
.venv/bin/python torrenthandler.py example.torrent --port 8000
# Then open:
# http://127.0.0.1:8000/        (selected file)
# http://127.0.0.1:8000/status  (engine status)
# http://127.0.0.1:8000/0       (file by index)
```

### Download only

```bash
.venv/bin/python torrenthandler.py example.torrent --download
```

### Programmatic usage (integration)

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

## Configuration

Main options in `config.py`:

- `DOWNLOAD_PATH`, `TORRENT_PORT_RANGE`, `MAX_WORKERS`
- `ENABLE_DHT`, `ENABLE_LSD`, `ENABLE_PEX`, `ENABLE_ENCRYPTED`, `ENABLE_PLAIN`
- `LOG_MSE_ERRORS` (verbose MSE handshake diagnostics)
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
- No magnet-link metadata download yet (`.torrent` file required).
- MSE/PE is best-effort; many peers fall back to plain. Incoming connections accept plain handshakes.
- No uTP (BEP-29); TCP peers only.
- Learning/integration project; not hardened for production use.

## License

GPLv3.
