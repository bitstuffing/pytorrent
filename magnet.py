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
    for candidate in params.get("xt", []):
        info_hash = _parse_btih(candidate)
        if info_hash is not None:
            break
    if info_hash is None:
        raise ValueError("magnet URI does not contain a btih info hash")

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
        name=display_name,
        display_name=display_name,
        dn=raw_name,
        trackers=trackers,
    )


parse_magnet_uri = parse_magnet
MagnetLink = MagnetInfo
