"""Torrent metadata parsing, file storage, and resume progress persistence."""

import hashlib
import json
import os
import threading
import time

import bencodepy


def decode(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


BLOCK_SIZE_V2 = 16384  # 16 KiB leaf blocks for BEP-52 merkle trees


def _sha256(data):
    return hashlib.sha256(data).digest()


def _validate_merkle_params(piece_length):
    """Validate a BEP-52 piece length (power of two, at least one 16KiB block)."""
    return (
        isinstance(piece_length, int)
        and piece_length >= BLOCK_SIZE_V2
        and piece_length % BLOCK_SIZE_V2 == 0
        and piece_length & (piece_length - 1) == 0
    )


def _zero_padded_blocks(file_data):
    """Return 16KiB zero-padded leaf blocks for ``file_data`` (BEP-52)."""
    blocks = []
    for i in range(0, max(1, len(file_data)), BLOCK_SIZE_V2):
        block = file_data[i:i + BLOCK_SIZE_V2]
        if len(block) < BLOCK_SIZE_V2:
            block += b"\x00" * (BLOCK_SIZE_V2 - len(block))
        blocks.append(block)
    if not blocks:
        blocks = [b"\x00" * BLOCK_SIZE_V2]
    return blocks


def _pad_level(level, power_of_two):
    """Right-pad a hash level to ``power_of_two`` with zero hashes."""
    return list(level) + [bytes(32)] * (power_of_two - len(level))


def _build_merkle_layers(leaves):
    """Build all merkle layers from 32-byte leaf hashes (layer 0 = leaves)."""
    if not leaves:
        return [[bytes(32)]]
    n = 1
    while n < len(leaves):
        n *= 2
    layers = [_pad_level(leaves, n)]
    level = layers[0]
    while len(level) > 1:
        level = [_sha256(level[i] + level[i + 1])
                 for i in range(0, len(level), 2)]
        layers.append(level)
    return layers


def _piece_layer_index(piece_length):
    """Layer number (0 = leaves) whose nodes each cover ``piece_length`` bytes."""
    index = 0
    span = BLOCK_SIZE_V2
    while span < piece_length:
        index += 1
        span *= 2
    return index


def merkle_root_and_proofs(file_data, piece_length):
    """Build the BEP-52 merkle tree for ``file_data``.

    Returns ``(root, piece_layer, layers)``. ``layers[0]`` contains the leaf
    hashes for 16KiB blocks (last block zero-padded), ``piece_layer`` contains
    one 32-byte hash per ``piece_length`` chunk of the file, and ``layers``
    includes all higher levels up to the root.
    """
    if not _validate_merkle_params(piece_length):
        raise ValueError("invalid BEP-52 piece length")
    if isinstance(file_data, str):
        file_data = file_data.encode("utf-8")
    data = bytes(file_data)
    leaves = [_sha256(block) for block in _zero_padded_blocks(data)]
    layers = _build_merkle_layers(leaves)
    root = layers[-1][0]
    layer_index = min(_piece_layer_index(piece_length), len(layers) - 1)
    pieces_count = max(1, (len(data) + piece_length - 1) // piece_length)
    piece_layer = layers[layer_index][:pieces_count]
    return root, piece_layer, layers


def merkle_root_from_piece_layer(layer):
    """Compute the merkle root from hashes at the piece layer."""
    if not layer:
        return _sha256(b"")
    level = list(layer)
    n = 1
    while n < len(level):
        n *= 2
    level = _pad_level(level, n)
    while len(level) > 1:
        level = [_sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def validate_piece_layers(torrent_info):
    # Validate piece layers against file tree roots (BEP-52).
    # Returns (ok, error_message). For v1-only torrents returns (True, None).
    if torrent_info.get("meta_version") != 2:
        return True, None
    piece_layers = torrent_info.get("piece_layers") or {}
    files = torrent_info.get("files") or []
    piece_length = torrent_info.get("piece_length") or 0
    for f in files:
        root = f.get("pieces_root")
        length = f.get("length", 0)
        if length <= 0:
            continue
        if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
            return False, f"missing pieces root for {f.get('path')}"
        if not _validate_merkle_params(piece_length):
            return False, "invalid piece length for v2 torrent"
        pieces_count = (length + piece_length - 1) // piece_length
        layer = piece_layers.get(bytes(root))
        if layer is None:
            # BEP-52 only requires a piece layer for files larger than one
            # piece. For a single-piece file the pieces root is the piece hash.
            if pieces_count == 1:
                continue
            return False, f"missing piece layer for {f.get('path')}"
        if len(layer) != pieces_count * 32:
            return False, f"piece layer length mismatch for {f.get('path')}"
        computed_root = merkle_root_from_piece_layer(
            [layer[i:i + 32] for i in range(0, len(layer), 32)]
        )
        if computed_root != bytes(root):
            return False, f"piece layer root mismatch for {f.get('path')}"
    return True, None


def v2_piece_hash(piece_data, piece_length):
    """Compute the BEP-52 piece hash for one piece of file data.

    ``piece_data`` may be shorter than ``piece_length`` for the last piece of a
    file; it is zero-padded to the next 16KiB block boundary. The piece hash is
    the merkle node whose subtree covers ``piece_length`` bytes: for a piece
    length of 16KiB this is the leaf hash, otherwise it is the hash of the
    zero-padded leaf hashes up to that layer.
    """
    if not _validate_merkle_params(piece_length):
        raise ValueError("invalid BEP-52 piece length")
    if isinstance(piece_data, str):
        piece_data = piece_data.encode("utf-8")
    data = bytes(piece_data[:piece_length])
    blocks = _zero_padded_blocks(data)
    # _zero_padded_blocks returns exactly piece_length / BLOCK_SIZE_V2 blocks;
    # for short data the final block is already zero-padded. For an empty piece
    # it returns a single 16KiB zero block, so larger piece lengths still need
    # the remaining blocks filled with zero hashes.
    leaves = [_sha256(block) for block in blocks]
    expected = piece_length // BLOCK_SIZE_V2
    if len(leaves) != expected:
        leaves = _pad_level(leaves, expected)
    layers = _build_merkle_layers(leaves)
    index = min(_piece_layer_index(piece_length), len(layers) - 1)
    return layers[index][0]


def merkle_root_layer(hashes, piece_length, data_length=None):
    """Return (root, piece_layer_hashes) for 16KiB leaf hashes.

    ``hashes`` is a list of 32-byte SHA-256 leaf hashes for 16KiB blocks.
    Empty blocks beyond EOF are represented by zero hashes.  The returned
    piece layer contains one hash per ``piece_length`` chunk of file data.

    ``data_length`` is the real file length and is used to determine how many
    pieces exist. If omitted it is inferred from the number of hashes (which
    may overcount a short last piece); pass it when the exact file length is
    known.
    """
    if not _validate_merkle_params(piece_length):
        raise ValueError("invalid BEP-52 piece length")
    if not hashes:
        return _sha256(b""), []
    layers = _build_merkle_layers(list(hashes))
    root = layers[-1][0]
    index = min(_piece_layer_index(piece_length), len(layers) - 1)
    level = layers[index]
    if data_length is None:
        data_length = len(hashes) * BLOCK_SIZE_V2
    piece_count = max(1, (int(data_length) + piece_length - 1) // piece_length)
    return root, list(level[:piece_count])


def _check_hash_request(base_layer, index, length, proof_layers, layer_counts=None):
    """Validate BEP-52 hash-request field constraints.

    Returns an error string, or ``None`` when the request is well formed.
    ``layer_counts``, when provided, maps layer numbers to their node counts.
    """
    if not isinstance(base_layer, int) or base_layer < 0:
        return "invalid base layer"
    if not isinstance(index, int) or index < 0:
        return "invalid index"
    if not isinstance(length, int) or length < 2 or length > 512:
        return "invalid length"
    if length & (length - 1):
        return "length is not a power of two"
    if index % length:
        return "index is not a multiple of length"
    if not isinstance(proof_layers, int) or proof_layers < 0:
        return "invalid proof layers"
    if layer_counts is not None:
        if base_layer >= len(layer_counts):
            return "base layer out of range"
        if index + length > layer_counts[base_layer]:
            return "request range out of bounds"
    return None


def build_v2_merkle_proof(file_data=None, piece_length=0, base_layer=0,
                          index=0, length=2, proof_layers=0,
                          leaf_hashes=None, data_length=None):
    """Build the layers needed to answer a BEP-52 hash request.

    The file can be supplied as raw ``file_data`` or as ``leaf_hashes`` (one
    32-byte SHA-256 hash per 16KiB block). ``base_layer`` 0 requests leaf
    hashes; the piece layer (the layer whose nodes cover ``piece_length``
    bytes) is also supported. Indexes are offsets within the requested layer.

    Returns ``(hashes, proof, error)`` where ``hashes`` is ``length * 32``
    bytes from the base layer, ``proof`` is the concatenated uncle hashes
    (lowest ancestor first), and ``error`` is a string on invalid input.
    """
    if not _validate_merkle_params(piece_length):
        return b"", b"", "invalid BEP-52 piece length"
    if data_length is None:
        if file_data is not None:
            if isinstance(file_data, str):
                file_data = file_data.encode("utf-8")
            data_length = len(file_data)
        elif leaf_hashes is not None:
            data_length = len(leaf_hashes) * BLOCK_SIZE_V2
        else:
            return b"", b"", "missing file data or leaf hashes"
    if file_data is not None and isinstance(file_data, str):
        file_data = file_data.encode("utf-8")
    if leaf_hashes is None:
        if file_data is None:
            return b"", b"", "missing file data or leaf hashes"
        leaf_hashes = [_sha256(block)
                       for block in _zero_padded_blocks(bytes(file_data))]
    try:
        layers = _build_merkle_layers(list(leaf_hashes))
    except (TypeError, ValueError):
        return b"", b"", "invalid leaf hashes"
    if any(
        not isinstance(h, (bytes, bytearray)) or len(h) != 32
        for h in layers[0]
    ):
        return b"", b"", "invalid leaf hashes"
    piece_count = max(1, (int(data_length) + piece_length - 1) // piece_length)
    # Hypercube-style request validation uses the unpadded node count at the
    # requested layer. For leaf requests this is the number of real 16KiB
    # blocks (the short last block counts as one).
    layer_counts = []
    for layer_idx, level in enumerate(layers):
        if layer_idx == 0:
            count = max(1, (int(data_length) + BLOCK_SIZE_V2 - 1) // BLOCK_SIZE_V2)
        elif layer_idx == _piece_layer_index(piece_length):
            count = piece_count
        else:
            span = BLOCK_SIZE_V2 * (1 << layer_idx)
            count = max(1, (int(data_length) + span - 1) // span)
        layer_counts.append(min(count, len(level)))
    error = _check_hash_request(base_layer, index, length, proof_layers,
                                layer_counts)
    if error is not None:
        return b"", b"", error

    level = layers[base_layer]
    hashes = bytearray()
    for i in range(index, index + length):
        node = level[i] if i < len(level) else bytes(32)
        hashes += bytes(node)

    proof = bytearray()
    # Reduce the requested range to a single node (no uncles needed for these
    # layers because the base hashes already cover the whole subtree).
    skip = length.bit_length() - 1
    cur_index = index
    for _ in range(skip):
        cur_index //= 2
    level_idx = base_layer + skip

    # Emit one uncle per remaining proof layer (lowest ancestor first).
    remaining = proof_layers - skip
    for i in range(max(0, remaining)):
        li = level_idx + i
        if li >= len(layers) - 1:
            break
        level = layers[li]
        sibling = cur_index ^ 1
        if cur_index >= len(level):
            # out of range - use zero padding
            proof += bytes(32)
        elif sibling < len(level):
            proof += bytes(level[sibling])
        else:
            proof += bytes(32)
        cur_index //= 2
    return bytes(hashes), bytes(proof), None


def validate_v2_hashes_proof(pieces_root, base_layer, index, length,
                             proof_layers, proof_hashes, hashes,
                             piece_length=0, expected_total_leaf_count=None,
                             expected_piece_count=None):
    """Validate a received BEP-52 hashes/proof message.

    ``hashes`` is the base-layer hash block and ``proof_hashes`` contains the
    uncle hashes from the lowest ancestor upwards. The proof is combined with
    the base hashes and rebuilt towards the root; it is valid when the result
    matches ``pieces_root``. Returns ``(ok, error)``.
    """
    if not isinstance(pieces_root, (bytes, bytearray)) or len(pieces_root) != 32:
        return False, "invalid pieces root"
    if not _validate_merkle_params(piece_length):
        return False, "invalid BEP-52 piece length"
    if isinstance(hashes, str):
        hashes = hashes.encode("utf-8")
    if isinstance(proof_hashes, str):
        proof_hashes = proof_hashes.encode("utf-8")
    hashes = bytes(hashes or b"")
    proof_hashes = bytes(proof_hashes or b"")
    if len(hashes) % 32 or len(proof_hashes) % 32:
        return False, "hashes are not 32-byte aligned"
    if not hashes:
        return False, "empty hashes"

    error = _check_hash_request(base_layer, index, length, proof_layers, None)
    if error is not None:
        return False, error
    if len(hashes) != length * 32:
        return False, "hashes length does not match request length"

    uncles = [proof_hashes[i:i + 32]
              for i in range(0, len(proof_hashes), 32)]
    if len(uncles) > proof_layers:
        return False, "too many proof hashes"

    # Determine the tree size from the expected counts. Both are optional but
    # the root cannot be verified without at least one of them.
    leaf_span = BLOCK_SIZE_V2 * (1 << base_layer)
    if expected_total_leaf_count is not None:
        total_span_count = int(expected_total_leaf_count)
        if total_span_count <= 0:
            return False, "invalid expected leaf count"
    elif expected_piece_count is not None:
        blocks_per_piece = piece_length // BLOCK_SIZE_V2
        total_span_count = int(expected_piece_count) * blocks_per_piece
        if total_span_count <= 0:
            return False, "invalid expected piece count"
    else:
        return False, "expected leaf or piece count is required"

    if expected_total_leaf_count is not None and expected_piece_count is not None:
        # The span counts at the base layer implied by both hints must agree.
        blocks_per_piece = piece_length // BLOCK_SIZE_V2
        if expected_piece_count * blocks_per_piece != expected_total_leaf_count:
            return False, "expected counts disagree"

    padded_count = 1
    while padded_count < total_span_count:
        padded_count *= 2
    if index + length > padded_count:
        return False, "request range exceeds expected tree size"

    level = [hashes[i:i + 32] for i in range(0, len(hashes), 32)]
    # Zero hashes are valid padding in BEP-52 merkle trees; do not reject.
    node_index = index
    proof_index = 0
    level_idx = base_layer
    # The base hashes cover `length` leaves/nodes; they can be reduced
    # log2(length) levels without any uncle hashes.
    skip = length.bit_length() - 1
    for _ in range(skip):
        if node_index % 2:
            return False, "unaligned hash range"
        node_index //= 2
        level_idx += 1
        next_level = [
            _sha256(level[i] + level[i + 1])
            for i in range(0, len(level) - 1, 2)
        ]
        level = next_level

    while proof_index < len(uncles):
        if level_idx >= padded_count.bit_length() - 1:
            return False, "proof for root"
        uncle = uncles[proof_index]
        if node_index % 2:
            level = [uncle] + level
        else:
            level.append(uncle)
        node_index //= 2
        level_idx += 1
        next_level = [
            _sha256(level[i] + level[i + 1])
            for i in range(0, len(level) - 1, 2)
        ]
        level = next_level
        proof_index += 1

    # If no/partial uncles were provided but the range covers a full subtree,
    # we can still climb to the root by hashing the provided hashes upward.
    # This only works when the range is aligned and spans the whole level.
    root_layer = padded_count.bit_length() - 1
    while level_idx < root_layer and len(level) > 1:
        if node_index % 2:
            return False, "missing uncle hash in proof"
        # When climbing above the covered range with no uncle, the sibling is
        # implicit only if the covered range is the entire subtree at this
        # level. That means index == 0 and the level spans the padded count.
        if len(level) != padded_count // (1 << level_idx):
            return False, "missing uncle hash in proof"
        # Whole level: combine in pairs upward.
        next_level = [
            _sha256(level[i] + level[i + 1])
            for i in range(0, len(level) - 1, 2)
        ]
        level = next_level
        node_index //= 2
        level_idx += 1

    if level_idx != root_layer or len(level) != 1:
        return False, "incomplete proof"
    if level[0] != bytes(pieces_root):
        return False, "merkle root mismatch"
    return True, None


def validate_hybrid_layout(torrent_info, info=None):
    """Sanity-check that v1 and v2 file layouts in a hybrid torrent agree.

    Compares file order, names, lengths and piece alignment. Returns
    ``(ok, error)``; for v1-only or v2-only torrents it returns ``(True, None)``.
    """
    if not torrent_info.get("hybrid") and torrent_info.get("meta_version") != 2:
        return True, None
    files = torrent_info.get("files") or []
    piece_length = torrent_info.get("piece_length") or 0
    if not _validate_merkle_params(piece_length):
        return False, "invalid piece length"
    v2_files = [f for f in files if f.get("pieces_root") is not None]
    v1_files = [f for f in files if f.get("pieces_root") is None]
    if not torrent_info.get("hybrid"):
        return True, None
    if info is not None and isinstance(info, dict):
        v1_entries = info.get(b"files")
        v1_expected = []
        if isinstance(v1_entries, list):
            for entry in v1_entries:
                if isinstance(entry, dict) and isinstance(entry.get(b"length"), int):
                    v1_expected.append(entry[b"length"])
        elif isinstance(info.get(b"length"), int):
            v1_expected = [info[b"length"]]
        if v1_expected:
            v1_lengths = [f.get("length", 0) for f in v1_files]
            if v1_lengths != v1_expected:
                return False, "v1 and v2 file lengths/order do not match"
    if not v2_files or not v1_files:
        # A single-file hybrid with only one v2 file is fine.
        return True, None
    v2_offsets = []
    offset = 0
    for f in v2_files:
        v2_offsets.append(offset)
        offset += f.get("length", 0)
        remainder = offset % piece_length
        if remainder and f.get("length", 0) > 0:
            offset += piece_length - remainder
    for f, expected_offset in zip(v1_files, v2_offsets):
        if f.get("offset") != expected_offset:
            return False, "v1 and v2 piece alignment do not match"
    return True, None


def _flatten_file_tree(tree, path=()):
    """Flatten a BEP-52 file tree into a list of file dicts."""
    files = []
    for key, value in sorted(tree.items(), key=lambda kv: kv[0]):
        if not isinstance(key, bytes):
            continue
        if key == b"":
            if not isinstance(value, dict):
                continue
            length = value.get(b"length")
            if not isinstance(length, int) or length < 0:
                raise ValueError("invalid v2 file length")
            attrs = value.get(b"attr", b"")
            if isinstance(attrs, bytes):
                attrs = attrs.decode("ascii", "replace")
            files.append({
                "path": "/".join(decode(p) for p in path),
                "length": length,
                "pieces_root": value.get(b"pieces root"),
                "attr": attrs,
            })
        else:
            if isinstance(value, dict):
                files.extend(_flatten_file_tree(value, path + (key,)))
    return files


def build_v2_piece_hashes(torrent_info):
    """Build a linear 32-byte-per-piece hash blob for a v2 torrent.

    Returns (pieces_hashes, total_pieces, padding_pieces). Padding pieces are
    alignment gaps introduced by BEP-52 and are returned so callers can mark
    them verified.
    """
    piece_length = torrent_info["piece_length"]
    piece_layers = torrent_info.get("piece_layers") or {}
    files = torrent_info.get("files") or []
    total_length = torrent_info.get("piece_space_length") or torrent_info.get("length") or 0
    total_pieces = (total_length + piece_length - 1) // piece_length if total_length else 0
    hashes = [bytes(32)] * total_pieces
    padding = set()

    for f in files:
        length = f.get("length", 0)
        offset = f.get("offset", 0)
        root = f.get("pieces_root")
        if length <= 0:
            continue
        if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
            continue
        start_piece = offset // piece_length
        end_piece = (offset + length + piece_length - 1) // piece_length
        layer = piece_layers.get(bytes(root))
        if layer is None:
            # Single-piece files omit the piece layer: the root is the hash.
            # For larger files the piece layer equals the leaves layer when
            # piece_length is one 16KiB block, so it is also omitted there and
            # can be recovered directly from the root hash.
            if end_piece - start_piece == 1:
                if 0 <= start_piece < total_pieces:
                    hashes[start_piece] = bytes(root)
            elif piece_length == BLOCK_SIZE_V2:
                blocks = (length + BLOCK_SIZE_V2 - 1) // BLOCK_SIZE_V2
                if blocks == 1:
                    if 0 <= start_piece < total_pieces:
                        hashes[start_piece] = bytes(root)
                else:
                    # The root is the hash of the zero-padded leaf hashes in
                    # this case. Without the file data we cannot recover
                    # individual leaves, but if the root itself is a leaf of
                    # a one-node layer the hash is known; otherwise skip.
                    pass
            continue
        count = min(end_piece - start_piece, len(layer) // 32)
        for i in range(count):
            idx = start_piece + i
            if 0 <= idx < total_pieces:
                hashes[idx] = layer[i * 32:(i + 1) * 32]

    covered = [False] * total_pieces
    for f in files:
        length = f.get("length", 0)
        offset = f.get("offset", 0)
        if length <= 0:
            continue
        start_piece = offset // piece_length
        end_piece = (offset + length - 1) // piece_length
        for idx in range(start_piece, min(end_piece + 1, total_pieces)):
            covered[idx] = True
    for idx, is_covered in enumerate(covered):
        if not is_covered:
            padding.add(idx)

    return b"".join(hashes), total_pieces, padding


def _normalize_piece_layers(layers):
    if layers is None:
        return {}
    if not isinstance(layers, dict):
        raise ValueError("invalid v2 piece layers")
    out = {}
    for root, data in layers.items():
        if not isinstance(root, bytes) or not isinstance(data, bytes):
            raise ValueError("invalid v2 piece layer entry")
        if len(root) != 32 or len(data) % 32 != 0:
            raise ValueError("invalid v2 piece layer hash lengths")
        out[root] = data
    return out


def parse_info_dict(info, trackers=None, info_hash=None, piece_layers=None):
    """Build the engine's metadata dictionary from a decoded ``info`` dict."""
    if not isinstance(info, dict):
        raise ValueError("torrent info must be a dictionary")

    name = decode(info.get(b"name.utf-8") or info.get(b"name") or b"")
    piece_length = info.get(b"piece length")
    if not isinstance(piece_length, int) or piece_length <= 0:
        raise ValueError("torrent info has an invalid piece length")

    meta_version = info.get(b"meta version")
    has_v2 = meta_version == 2 and b"file tree" in info
    has_v1 = b"pieces" in info

    if not has_v2 and not has_v1:
        raise ValueError("torrent info has neither v1 pieces nor v2 file tree")

    info_hash_v1 = None
    info_hash_v2 = None
    if has_v1:
        info_hash_v1 = hashlib.sha1(bencodepy.encode(info)).digest()
    if has_v2:
        info_hash_v2 = _sha256(bencodepy.encode(info))

    # Primary identity: keep v1 for hybrid/v1 compat, use truncated v2 for v2-only.
    if info_hash is None:
        if has_v1:
            info_hash = info_hash_v1
        else:
            info_hash = info_hash_v2[:20]

    pieces = info.get(b"pieces")
    if has_v1:
        if not isinstance(pieces, bytes) or len(pieces) % 20 != 0:
            raise ValueError("torrent info has invalid piece hashes")
    else:
        pieces = b""

    files = []
    offset = 0
    normalized_layers = _normalize_piece_layers(piece_layers)

    if has_v2:
        tree = info.get(b"file tree")
        if not isinstance(tree, dict):
            raise ValueError("invalid v2 file tree")
        raw_files = _flatten_file_tree(tree)
        # Map files into piece space with alignment gaps (BEP-52).
        for f in raw_files:
            # skip padding files in file list exposed to storage? keep them as files for layout
            length = f["length"]
            start = offset
            files.append({
                "path": f["path"] or name,
                "length": length,
                "offset": start,
                "pieces_root": f.get("pieces_root"),
                "attr": f.get("attr", ""),
            })
            offset += length
            # pad to piece boundary if next file exists and current is non-empty
            # BEP-52: "Files are mapped into this piece address space so that each
            # non-empty file is aligned to a piece boundary..." so padding is implicit.
            if length > 0:
                remainder = offset % piece_length
                if remainder != 0:
                    offset += (piece_length - remainder)
        # If there are v1 files too (hybrid), prefer v2 layout lengths; v1 layout should match.
        if not files and has_v1:
            pass
    else:
        if b"files" in info:
            for entry in info[b"files"]:
                if not isinstance(entry, dict):
                    raise ValueError("torrent file entry must be a dictionary")
                path = "/".join(decode(part) for part in entry[b"path"])
                length = entry[b"length"]
                if not isinstance(length, int) or length < 0:
                    raise ValueError("torrent file has an invalid length")
                files.append({"path": path, "length": length, "offset": offset})
                offset += length
        else:
            length = info[b"length"]
            if not isinstance(length, int) or length < 0:
                raise ValueError("torrent has an invalid length")
            files.append({"path": name, "length": length, "offset": 0})
            offset = length

    tracker_list = []
    for tracker in trackers or []:
        tracker = decode(tracker)
        if tracker:
            tracker_list.append(tracker)

    total_length = sum(f["length"] for f in files)
    # For v2, piece space length includes alignment padding.
    piece_space_length = offset

    result = {
        "name": name,
        "pieces": pieces,
        "piece_length": piece_length,
        "files": files,
        "info_hash": info_hash,
        "info_hash_v1": info_hash_v1,
        "info_hash_v2": info_hash_v2,
        "info_hash_v2_truncated": info_hash_v2[:20] if info_hash_v2 else None,
        "meta_version": 2 if has_v2 else 1,
        "hybrid": bool(has_v1 and has_v2),
        "piece_layers": normalized_layers,
        "length": total_length,
        "piece_space_length": piece_space_length,
        "trackers": tracker_list,
    }
    ok, err = validate_piece_layers(result)
    if not ok:
        raise ValueError(err)
    return result


def parse_torrent(torrent_path):
    """Parse a .torrent file into the engine's metadata dictionary."""
    with open(torrent_path, "rb") as f:
        torrent_data = bencodepy.decode(f.read())

    info = torrent_data[b"info"]
    # For hybrid torrents the v1 infohash is SHA-1; for v2-only it's the
    # truncated SHA-256. parse_info_dict picks the right primary identity.
    info_hash = None

    trackers = []
    if b"announce" in torrent_data:
        trackers.append(decode(torrent_data[b"announce"]))
    if b"announce-list" in torrent_data:
        for tier in torrent_data[b"announce-list"]:
            for tracker in tier:
                trackers.append(decode(tracker))

    piece_layers = torrent_data.get(b"piece layers")
    return parse_info_dict(info, trackers=trackers, info_hash=info_hash,
                           piece_layers=piece_layers)


class TorrentStorage:
    """Maps torrent byte ranges onto files in the download directory."""

    def __init__(self, torrent_info, download_root):
        self.torrent_info = torrent_info
        self.directory = os.path.join(download_root, torrent_info["name"])
        self.progress_path = os.path.join(self.directory, "download.progress")
        self.lock = threading.Lock()
        os.makedirs(self.directory, exist_ok=True)
        self.prepare_files()

    def prepare_files(self):
        """Create sparse placeholder files for every torrent entry."""
        for file in self.torrent_info["files"]:
            rel = file["path"].replace("\\", "/").lstrip("/")
            parts = [p for p in rel.split("/") if p not in ("", ".", "..")]
            full = os.path.join(self.directory, *parts)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            length = file["length"]
            file["full_path"] = full
            if not os.path.exists(full) or os.path.getsize(full) != length:
                with open(full, "wb") as f:
                    if length:
                        f.truncate(length)

    def write_piece(self, index, piece_length, data):
        """Write a verified piece across every file it spans."""
        global_start = index * piece_length
        global_end = global_start + len(data)
        with self.lock:
            for file in self.torrent_info["files"]:
                f_start = file["offset"]
                f_end = f_start + file["length"]
                if global_end <= f_start or global_start >= f_end:
                    continue
                start = max(global_start, f_start)
                end = min(global_end, f_end)
                with open(file["full_path"], "r+b") as f:
                    f.seek(start - f_start)
                    f.write(data[start - global_start:end - global_start])

    def read_global_range(self, start, end):
        """Read verified bytes ``[start, end)`` from the backing files."""
        out = bytearray()
        with self.lock:
            pos = start
            while pos < end:
                for file in self.torrent_info["files"]:
                    f_start = file["offset"]
                    f_end = f_start + file["length"]
                    if pos < f_start or pos >= f_end:
                        continue
                    take = min(end, f_end) - pos
                    with open(file["full_path"], "rb") as f:
                        f.seek(pos - f_start)
                        out += f.read(take)
                    pos += take
                    break
        return bytes(out)

    def load_progress(self, total_pieces):
        """Return saved verified piece indices, or None if no valid save exists."""
        if not os.path.exists(self.progress_path):
            return None
        try:
            with open(self.progress_path, "r") as f:
                data = json.load(f)
            return {
                int(i) for i in data.get("downloaded_pieces", [])
                if 0 <= int(i) < total_pieces
            }
        except (OSError, ValueError, TypeError):
            return None

    def save_progress(self, verified_pieces):
        data = {
            "downloaded_pieces": sorted(verified_pieces),
            "updated": time.time(),
        }
        tmp = self.progress_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.replace(tmp, self.progress_path)
        except OSError:
            pass
