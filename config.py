DOWNLOAD_PATH = './downloads/'
SERVER_PORT = 8000
TORRENT_PORT_RANGE = (6881, 6891)
MAX_WORKERS = 5
MAX_TIMEOUT_PER_CONNECTION = 20
ENABLE_PLAIN = True
ENABLE_ENCRYPTED = True
# Most peers do not speak our MSE implementation; keep the UI quiet when the
# encrypted attempt fails and we fall back to the plain handshake.
LOG_MSE_ERRORS = False

# Peer discovery / swarm helpers (all best-effort, failures are non-fatal).
ENABLE_DHT = True
ENABLE_LSD = True
ENABLE_PEX = True

# Block requests pipelined per peer (16 KiB blocks).
REQUEST_BATCH = 12
# Max blocks in flight per peer (endgame uses a larger pipeline).
MAX_INFLIGHT = 48
MAX_INFLIGHT_ENDGAME = 96
# How many pieces ahead of the cursor the picker will look for work.
PIECE_WINDOW = 256
# Drop a connected peer that delivered no data after this many seconds.
PEER_IDLE_DROP = 90

# DHT bootstrap nodes.
DHT_BOOTSTRAP = [
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.libtorrent.org", 25401),
]
# BEP-14 local peer discovery multicast group.
LSD_GROUP = "239.192.152.143"
LSD_PORT = 6771

TRACKERS_URL = "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_best.txt"

# Streaming server
STREAM_CHUNK_SIZE = 512 * 1024
STREAM_READ_TIMEOUT = 120
STREAM_PREBUFFER_TIMEOUT = 60
