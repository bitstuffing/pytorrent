"""Magnet URI parsing for BitTorrent links (BEP-9 metadata source).

Only the standard library is used.  Supported fields are ``xt`` with
``urn:btih:`` hex or base32 info hashes, ``dn`` display names, and repeated
``tr`` tracker URLs.  Unknown parameters are ignored.
"""

import base64
import binascii
import re
from urllib.parse import parse_qs, urlsplit

_HEX_HASH = re.compile(r"^[0-9a-fA-F]{40}$")
_BASE32_HASH = re.compile(r"^[A-Za-z2-7]{32}$")
_BTMH_HEX = re.compile(r"^[0-9a-fA-F]{68}$")  # multihash prefix 1220 + 64 hex sha256


class MagnetInfo(dict):
    """Dictionary result with attribute access for convenience."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def is_magnet(value):
    """Return True when ``value`` looks like a magnet URI."""
    return isinstance(value, str) and value.strip().lower().startswith("magnet:")


def _parse_btih(value):
    text = value.strip()
    if text[:9].lower() == "urn:btih:":
        text = text[9:]
    else:
        return None
    if _HEX_HASH.match(text):
        try:
            return bytes.fromhex(text)
        except ValueError:
            return None
    if _BASE32_HASH.match(text):
        try:
            digest = base64.b32decode(text.upper(), casefold=True)
        except (binascii.Error, ValueError):
            return None
        if len(digest) == 20:
            return digest
    return None


def _parse_btmh(value):
    # Parse a v2 multihash magnet (urn:btmh:1220<sha256-hex>).
    # Returns (truncated_20_bytes, full_32_bytes) or None.
    text = value.strip()
    if text[:9].lower() != "urn:btmh:":
        return None
    payload = text[9:]
    if not _BTMH_HEX.match(payload):
        return None
    try:
        raw = bytes.fromhex(payload)
    except ValueError:
        return None
    # multihash: 0x12 (sha2-256) + 0x20 (32 bytes)
    if len(raw) == 34 and raw[0] == 0x12 and raw[1] == 0x20:
        full = raw[2:]
        return full[:20], full
    return None


def parse_magnet(uri):
    """Parse a magnet URI into an info hash, display name, and trackers."""
    if not isinstance(uri, str):
        raise ValueError("magnet URI must be a string")
    text = uri.strip()
    if not text.lower().startswith("magnet:"):
        raise ValueError("not a magnet URI")
    parsed = urlsplit(text)
    if parsed.scheme.lower() != "magnet":
        raise ValueError("not a magnet URI")
    params = parse_qs(parsed.query, keep_blank_values=False)

    info_hash = None
    info_hash_v2 = None
    for candidate in params.get("xt", []):
        parsed_v2 = _parse_btmh(candidate)
        if parsed_v2 is not None:
            info_hash, info_hash_v2 = parsed_v2
            break
        info_hash = _parse_btih(candidate)
        if info_hash is not None:
            break
    if info_hash is None:
        raise ValueError("magnet URI does not contain a supported btih/btmh info hash")

    raw_name = None
    for candidate in params.get("dn", []):
        candidate = candidate.strip()
        if candidate:
            raw_name = candidate
            break

    trackers = []
    seen = set()
    for candidate in params.get("tr", []):
        tracker = candidate.strip()
        if tracker and tracker not in seen:
            seen.add(tracker)
            trackers.append(tracker)

    display_name = raw_name or info_hash.hex()
    return MagnetInfo(
        uri=text,
        info_hash=info_hash,
        info_hash_v2=info_hash_v2,
        name=display_name,
        display_name=display_name,
        dn=raw_name,
        trackers=trackers,
    )


parse_magnet_uri = parse_magnet
MagnetLink = MagnetInfo
