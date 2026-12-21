"""Runtime configuration defaults for the PyTorrent engine."""

# Storage and listening ports.
DOWNLOAD_PATH = "./downloads/"
SERVER_PORT = 8000
TORRENT_PORT_RANGE = (6881, 6891)
MAX_WORKERS = 5
MAX_TIMEOUT_PER_CONNECTION = 20
CONFIG_PATH = "pytorrent-settings.json"

# Multi-torrent scheduling and connection limits.
MAX_ACTIVE_DOWNLOADS = 4
MAX_CONNECTIONS_PER_TORRENT = 30
MAX_TOTAL_CONNECTIONS = 120
MAX_PEERS_PER_TORRENT = 80
CONNECTION_TIMEOUT = 15

# Rate limits in KiB per second; 0 means unlimited.
DOWNLOAD_RATE_LIMIT_KBPS = 0
UPLOAD_RATE_LIMIT_KBPS = 0
RATIO_LIMIT = 0.0
SEED_TIME_LIMIT = 0

# Tracker announce tuning.
TRACKER_REANNOUNCE_INTERVAL = 30
TRACKER_MIN_INTERVAL = 60
TRACKER_MAX_INTERVAL = 1800
STARVED_PEER_THRESHOLD = 3
NUMWANT_NORMAL = 80
NUMWANT_STARVED = 100

# Handshake preferences.  Most peers do not implement MSE, so encrypted
# failures fall back to the plain handshake and stay quiet by default.
ENABLE_PLAIN = True

# uTP (BEP-29) transport. Experimental; TCP remains the default path.
ENABLE_UTP = False
UTP_PORT = 0  # 0 = same as TCP listen port when enabled
ENABLE_ENCRYPTED = True
LOG_MSE_ERRORS = False

# Peer discovery.  Every helper is best-effort; failures are non-fatal.
ENABLE_DHT = True
ENABLE_LSD = True
ENABLE_PEX = True

# Block pipelining.  Blocks are 16 KiB; endgame keeps more requests in flight.
REQUEST_BATCH = 12
MAX_INFLIGHT = 48
MAX_INFLIGHT_ENDGAME = 96

# Piece scheduling: pieces inspected ahead of the cursor, and the idle timeout
# after which a connected peer that delivered no data is dropped.
PIECE_WINDOW = 256
PEER_IDLE_DROP = 90

# DHT bootstrap nodes and BEP-14 local peer discovery.
DHT_BOOTSTRAP = [
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.libtorrent.org", 25401),
]
LSD_GROUP = "239.192.152.143"
LSD_PORT = 6771

# Optional public tracker list used in addition to the torrent's announce URLs.
TRACKERS_URL = "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_best.txt"

# Session persistence defaults.  A session JSON stores open torrents (path or
# magnet), paused state, sequential mode, and selected file index.
SESSION_PATH = "pytorrent-session.json"
SEQUENTIAL = False

# Upload choking policy: interested peers per upload slot plus one rotated
# optimistic unchoke every interval.
UPLOAD_SLOTS = 4
OPTIMISTIC_UNCHOKE_INTERVAL = 30

# HTTP Range streaming server.
STREAM_CHUNK_SIZE = 512 * 1024
STREAM_READ_TIMEOUT = 120
STREAM_PREBUFFER_TIMEOUT = 60
