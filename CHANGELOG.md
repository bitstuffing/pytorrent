# Changelog

## [Unreleased]

Major rework of the project into a pure-Python BitTorrent engine intended for integration into other Python programs.

### Added
- **Piece engine (`PieceManager`)** with seek-aware selection:
  - byte-offset cursor (`set_cursor_for_byte`) to prioritize the playback/read position;
  - hot window and prefetch window ahead of the cursor;
  - endgame mode and stale block re-requesting;
  - in-flight block tracking and per-peer request cleanup.
- **Peer connections (`PeerConnection`)** with dedicated worker threads:
  - pipelined block requests (`REQUEST_BATCH`, `MAX_INFLIGHT`, `MAX_INFLIGHT_ENDGAME`);
  - handling of `choke/unchoke/interested`, `have`, `bitfield`, `request/piece`;
  - BEP-10 extension protocol and BEP-11 PEX (`ut_pex`) support;
  - `have` announcements for completed pieces and basic block serving (seeding).
- **Best-effort peer discovery**:
  - minimal UDP DHT node (BEP-5, `dht.py`) with bootstrap and `get_peers`/`announce_peer`/`ping`;
  - Local Service Discovery multicast (BEP-14, `lsd.py`);
  - HTTP(S) and UDP tracker announces (BEP-15) from `.torrent` announce/announce-list plus a configurable tracker list;
  - dynamic `numwant` and faster re-announces while the swarm is peer-starved.
- **Incoming peer connections**: TCP listener on a free port from `TORRENT_PORT_RANGE` accepting plain handshakes.
- **HTTP streaming server** (`streaming.py`, `TorrentStreamServer`):
  - HTTP `Range` support for seeking;
  - automatic main video/audio file selection;
  - status/index endpoints (`/status`, `/<index>`);
  - moves the engine cursor to the requested byte offset.
- **CLI** (`torrenthandler.py`): `python torrenthandler.py <file.torrent> [--port N] [--file N] [--download]`.
- **Resume/verification**: progress persistence in `download.progress` and SHA-1 piece verification.
- **Tests**: unit and end-to-end tests (`tests/test_units.py`, `tests/e2e_pure.py`, `tests/e2e_local.py`, local tracker helper).

### Changed
- **Backend split into layers** while preserving the public API:
  - `piecemanager.py` owns piece/block state and seek-aware scheduling;
  - `peerconnection.py` owns one peer wire-protocol session;
  - `storage.py` owns metadata parsing, file mapping, disk I/O, and resume progress;
  - `trackerclient.py` owns HTTP(S)/UDP announces and peer-list parsing;
  - `torrenthandler.py` remains the coordinator and CLI, and re-exports `PieceManager`, `PeerConnection`, and `BLOCK_SIZE`.
- **Presentation layer (`ui.py`)** separated as a reusable Rich dashboard component (status provider + log buffer + refresh worker) while keeping the existing CLI contract.
- **`handshakehandler.py`** rewritten:
  - clearer plain handshake flow;
  - pure-Python MSE/PE (Diffie-Hellman 768-bit MODP MSE prime, SHA-1, RC4) with VC/PadB synchronization;
  - fallback to plain handshake when encryption fails;
  - incoming plain handshake support (`accept_plain`) and extension-protocol flag handling.
- **`config.py`** expanded with DHT/LSD/PEX toggles, request pipeline limits, piece windows, peer/streaming timeouts, and tracker/bootstrap defaults.
- **`README.md`** rewritten with integration-oriented documentation and supported protocol summary.
- **`requirements.txt`**: added `requests`.

### Known limitations
- UDP tracker support is best-effort (compact IPv4 peers; no scrape/auth extensions).
- DHT/LSD/PEX are best-effort and cannot recover a dead or firewalled swarm.
- No magnet metadata download (`.torrent` file required).
- MSE/PE is best-effort; incoming connections are plain only.
- No uTP (BEP-29); TCP only.
- Learning/integration project; not production-hardened.
