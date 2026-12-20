"""BEP-9 metadata exchange helpers implemented with the standard library.

Provides bencode encode/decode helpers and metadata message construction for
``ut_metadata`` request/data/reject messages.
"""

METADATA_PIECE_SIZE = 16 * 1024
MAX_METADATA_SIZE = 32 * 1024 * 1024
REQUEST_TIMEOUT = 15.0

MSG_REQUEST = 0
MSG_DATA = 1
MSG_REJECT = 2

UT_METADATA = b"ut_metadata"
UT_PEX = b"ut_pex"


def _encode(value):
    if isinstance(value, bool):
        value = int(value)
    if isinstance(value, int):
        return b"i" + str(value).encode("ascii") + b"e"
    if isinstance(value, bytes):
        return str(len(value)).encode("ascii") + b":" + value
    if isinstance(value, str):
        return _encode(value.encode("utf-8"))
    if isinstance(value, (list, tuple)):
        return b"l" + b"".join(_encode(item) for item in value) + b"e"
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            raw_key = key.encode("utf-8") if isinstance(key, str) else key
            if not isinstance(raw_key, bytes):
                raise TypeError("bencode dictionary keys must be bytes or str")
            items.append((raw_key, item))
        items.sort(key=lambda pair: pair[0])
        body = b"".join(_encode(key) + _encode(item) for key, item in items)
        return b"d" + body + b"e"
    raise TypeError(f"unsupported bencode type: {type(value).__name__}")


def bencode(value):
    return _encode(value)


def _decode(data, index):
    if index >= len(data):
        raise ValueError("truncated bencode data")
    marker = data[index:index + 1]
    if marker == b"i":
        end = data.index(b"e", index + 1)
        raw = data[index + 1:end]
        if not raw:
            raise ValueError("empty bencode integer")
        return int(raw), end + 1
    if marker == b"l":
        index += 1
        items = []
        while index < len(data) and data[index:index + 1] != b"e":
            item, index = _decode(data, index)
            items.append(item)
        if index >= len(data):
            raise ValueError("unterminated bencode list")
        return items, index + 1
    if marker == b"d":
        index += 1
        result = {}
        while index < len(data) and data[index:index + 1] != b"e":
            key, index = _decode(data, index)
            if not isinstance(key, bytes):
                raise ValueError("bencode dictionary key must be bytes")
            value, index = _decode(data, index)
            result[key] = value
        if index >= len(data):
            raise ValueError("unterminated bencode dictionary")
        return result, index + 1
    if b"0" <= marker <= b"9":
        colon = data.index(b":", index)
        length = int(data[index:colon])
        start = colon + 1
        end = start + length
        if length < 0 or end > len(data):
            raise ValueError("truncated bencode string")
        return data[start:end], end
    raise ValueError("invalid bencode marker")


def bdecode(data):
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("bencode data must be bytes")
    data = bytes(data)
    value, end = _decode(data, 0)
    if end != len(data):
        raise ValueError("trailing bytes after bencode value")
    return value


def split_bencoded(data):
    """Decode the first bencoded value and return ``(value, trailing)``."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("bencode data must be bytes")
    data = bytes(data)
    value, end = _decode(data, 0)
    return value, data[end:]


def decode_metadata(data):
    """Decode a complete BEP-9 metadata payload (bencoded info dict)."""
    return bdecode(data)


def metadata_piece_count(total_size):
    if total_size <= 0:
        return 0
    return (total_size + METADATA_PIECE_SIZE - 1) // METADATA_PIECE_SIZE


def build_metadata_header(msg_type, piece, total_size=None):
    header = {
        b"msg_type": int(msg_type),
        b"piece": int(piece),
    }
    if total_size is not None:
        header[b"total_size"] = int(total_size)
    return bencode(header)


def build_metadata_message(msg_type, piece, total_size=None, data=b""):
    header = build_metadata_header(msg_type, piece, total_size=total_size)
    return header + (bytes(data) if data else b"")
