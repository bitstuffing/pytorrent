# Changelog

## [3.0.0] - Unreleased

Engine and terminal UX release: session persistence, runtime torrent management, enforced connection limits, sequential piece selection, basic upload choking, and expanded dashboard commands.

### Added
- **BEP-52 v2 / hybrid metadata support**: `storage.parse_torrent()` now reads v2 and hybrid info dictionaries, computes SHA-256 v2 info hashes and truncated identifiers, parses file trees and piece layers, validates piece layers, and exposes v1/v2/hybrid identity fields. `build_v2_piece_hashes()` maps piece layers into the engine's linear piece space and returns alignment-gap pieces for auto-verification. `PieceManager` handles 20- or 32-byte piece hashes and `PeerConnection` verifies v2 pieces with SHA-256 and handles `hash request` / `hashes` / `hash reject` messages. Magnet parsing accepts `urn:btmh:` v2 multihash links, and the handshake advertises v2 support.
- **BEP-29 uTP transport (`utp.py`)**: real uTP packet codec (header/extensions/selective ACK), connection state machine (SYN/STATE/DATA/FIN/RESET), retransmit/timeout/backoff, RTT estimation, LEDBAT-style delay/window control, socket-like adapter, UDP listener with connection demux, and opt-in outgoing/incoming uTP integration via `enable_utp` / `utp_port` (shared manager listener).
- **Session persistence (`session.py`)**: JSON session files (schema `1`) storing torrent sources (`.torrent` paths or magnet URIs), selected file index, paused state, sequential flag, download-only flag, and a `settings_path` reference. Includes tolerant normalization plus `load_session()` and atomic `save_session()` helpers.
- **CLI session and sequential flags**: `--session PATH`, `--load-session`, `--save-session`, and `--sequential`. `--session` defaults to `pytorrent-session.json` (also `Settings.session_path`).
- **Runtime management**: `TorrentManager` supports adding torrent/magnet sources at runtime (`add(..., sequential=None)`), pausing/resuming/removing torrents, `set_sequential(id=None, enabled=True)`, `toggle_sequential(id=None)`, and `save_session(path=None)`/`load_session(path=None)`.
- **Sequential mode**: `PieceManager` accepts `sequential` / `set_sequential()` / `toggle_sequential()` and walks linearly from the cursor to the end, then from the start, instead of using the default streaming window ordering. `TorrentHandler` exposes `sequential`, `set_sequential()`, `toggle_sequential()`, and `mode_name`.
- **Enforced connection limits**: `max_total_connections` and `max_connections_per_torrent` reserve and limit active peer sessions (outgoing and incoming), and `max_peers_per_torrent` caps stored peers.
- **Basic upload choking**: upload slots (`upload_slots`, default `4`) are assigned to interested peers and one optimistic unchoke slot is rotated every `optimistic_unchoke_interval` seconds (default `30`); choked peers are not sent piece data.
- **Dashboard keys**: `h` toggles a full help overlay; `a` prompts to add a torrent path or magnet URI; `o` toggles sequential mode for the selected torrent; `w` saves the session and settings; `space` pauses/resumes the selected download. Existing navigation, details/settings, pause/resume/remove, and limit-setting keys are kept.
- **Dashboard details/settings**: the details panel shows piece-order mode/sequential state from the top-level snapshot fields (`mode`/`modes`/`sequential`) and share ratio (`ratio`), falling back to per-download `mode`/`sequential`/`ratio` fields when the top-level fields are absent; the settings panel summarises download/upload limits, ratio/seed limits, and connection limits in addition to the raw settings fields. Snapshots without the new fields still render unchanged.
- **Settings keys**: `session_path`, `sequential`, `upload_slots`, and `optimistic_unchoke_interval`.
- **Unit tests (`tests/test_units.py`)**: deterministic tests for the new dashboard helpers, key command mapping/emission, help overlay, sequential/ratio rendering, limit summaries, add-source prompt fallback, and non-TTY rendering safety.

### Changed
- **Status snapshot**: top-level fields `sequential`, `mode`, `modes`, `ratio`, `session_path`, and `connections` expose the selected torrent's piece-order mode, aggregate share ratio, session path, and connection count. Download entries add optional `sequential`, `mode`, and `ratio` fields while keeping the schema `1` keys; the global key set is unchanged.
- **`README.md`** updated with sessions, sequential mode, runtime management, dashboard keys, new CLI flags/settings, and current limitations.

### Known limitations
- UDP tracker support is best-effort (compact IPv4 peers; no scrape/auth extensions).
- DHT/LSD/PEX are best-effort and cannot recover a dead or firewalled swarm.
- Magnet metadata fetch requires a reachable peer supporting BEP-9 `ut_metadata`; magnet links without `tr` trackers depend on DHT.
- MSE/PE is best-effort; incoming connections are plain only.
- uTP (BEP-29) is implemented as standalone primitives in `utp.py`; live peer sessions still use TCP only.
- BitTorrent v2/hybrid metadata parsing and SHA-256 piece verification are supported; full v2 hash-request/hashes message exchange and complete piece-layer validation are not implemented.
- Upload choking is a basic slot/optimistic-unchoke policy rather than a full tit-for-tat reputation algorithm.
- Learning/integration project; not production-hardened.

## [2.0.0] - Unreleased

Multi-torrent release: live settings, global and per-torrent rate limits, configurable swarm behaviour, and an eMule-like terminal UI.

### Added
- **`Settings` (`settings.py`)**: JSON-backed dataclass with `to_dict()`, `from_dict()`, `load()`, `save()`, and validation/clamping. Unknown keys are ignored and numeric strings are accepted where reasonable.
- **`RateLimiter` (`ratelimiter.py`)**: thread-safe token bucket with `configure(rate_bytes_per_sec)` and `acquire(num_bytes, timeout=None)`. A rate of `0` means unlimited. Global and per-torrent limiters are supported.
- **`TorrentManager` (`manager.py`)**: multi-torrent coordinator with `add`, `start`, `stop`, `wait`, `remove`, `pause`, `resume`, `set_setting`, `save_settings`, `get_handler`, and `status_snapshot()`. Extra torrents are queued according to `max_active_downloads`.
- **Stable status snapshot** for the UI (`schema: 1`) with global rates, per-download progress, state, peers, ETA, piece counts, MSE/plain handshake counts, and the effective settings.
- **eMule-like terminal dashboard**: compact per-download rows with progress bars, global rates, selectable details, and a settings panel, while preserving the existing `Dashboard` API (`set_status_provider`, `log`, `print`, `refresh`, `start`, `stop`, `render`).
- **Interactive commands**: `quit`, `toggle_details`, `toggle_settings`, `select_next`, `select_prev`, `pause`, `resume`, `remove`, `set_download_rate`, `set_upload_rate`, `set_max_connections`, and `set_starved_interval` via `set_command_handler()` / `handle_key()`.
- **CLI flags**: `--settings PATH`, `--download-rate KBPS`, `--upload-rate KBPS`, `--max-connections N`, `--starved-interval SECONDS`, `--numwant N`, `--starved-numwant N`, `--save-settings`, `--download`, `--port N`, and `--file INDEX`. Multiple torrent paths are accepted in one invocation.
- **Magnet link support**:
  - magnet URI parsing (`magnet.py`): `xt` with `urn:btih:` (40-character hex or 32-character base32 info hash), `dn` display name, and repeated `tr` trackers; unknown parameters are ignored.
  - BEP-9 metadata exchange (`metadata.py`): `ut_metadata` over the BEP-10 extension handshake (`request`/`data`/`reject`), 16 KiB metadata pieces, SHA-1 verification against the info hash, and decoding of `info` into a normal torrent.
  - `TorrentHandler`, `TorrentManager`, and the CLI accept magnet URIs anywhere a `.torrent` path is accepted, including mixed positional arguments. While metadata is unknown the state is `Fetching metadata` and download waits; once metadata arrives storage/pieces initialize and the download continues normally.
  - Dashboard (`ui.py`) renders the `Fetching metadata` state with its own style, shows `--` for an unknown size and `-` for unknown pieces instead of `0 B`/`0/0`, and displays the magnet display name or info hash until the real name is available.
  - Unit tests for magnet parsing (`tests/test_units.py`).

### Changed
- **`PeerConnection`** accepts optional `settings`, `download_limiter`, and `upload_limiter`. Piece payloads are charged to the limiters after reception and before transmission; handshakes and keepalives are not rate limited. Request batches and in-flight windows follow settings when provided.
- **`TrackerClient`** accepts optional `settings` and uses `numwant_normal`, `numwant_starved`, `starved_peer_threshold`, `tracker_reannounce_interval`, `tracker_min_interval`, and `tracker_max_interval`. Added `numwant_for(active_peers)` and `retry_interval(active_peers)` helpers.
- **`PieceManager`** accepts optional `settings` or a `piece_window` override for `request_batch` and prefetch-window sizing. Existing constructor calls and defaults are unchanged.
- **`HandshakeHandler`** accepts optional `settings` and reads `log_mse_errors` from them when present.
- **`TorrentStreamServer`** reads `server_port`, `stream_chunk_size`, `stream_read_timeout`, and `stream_prebuffer_timeout` from the handler settings when available, falling back to `config.py`.
- **`README.md`** rewritten for multi-torrent usage, settings, rate limits, the eMule-like UI, the snapshot schema, and the CLI contract.
- Existing public APIs remain compatible: `TorrentHandler(path, console=None)`, `start()`, `stop()`, `status_table()`, `read_global_range()`, `PieceManager`, `PeerConnection`, and `streaming.TorrentStreamServer`.

### Known limitations
- UDP tracker support is best-effort (compact IPv4 peers; no scrape/auth extensions).
- DHT/LSD/PEX are best-effort and cannot recover a dead or firewalled swarm.
- Magnet metadata fetch requires a reachable peer supporting BEP-9 `ut_metadata`; magnet links without `tr` trackers depend on DHT.
- MSE/PE is best-effort; incoming connections are plain only.
- No uTP (BEP-29); TCP only.
- Learning/integration project; not production-hardened.

## [1.0.0] - Unreleased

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
