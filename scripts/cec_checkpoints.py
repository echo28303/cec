"""Sole bounded CECCHK1 checkpoint response decoder for current local tools.

Raw native files and replay fields are untrusted DATA until native/common replay.
No HTTP requests, alternate parser, JSON facade, base64 conversion or retry lives
here. Callers retain their own route, deadline, authority and publication bounds.
"""
import struct
from typing import NamedTuple

MEDIA_TYPE = "application/vnd.cec.checkpoints.v1+octet-stream"
MAX_BODY = 64 * 1024 * 1024
MAX_BLOCK = 48 * 1024 * 1024
MAX_COMMIT = 4 * 1024 * 1024
HEADER_BYTES = 32
RECORD_BYTES = 120
U64_MAX = (1 << 64) - 1
CODES = (None, "MALFORMED", "WRONG_NETWORK", "WRONG_PROFILE", "WRONG_EPOCH",
         "INVALID_PROOF", "INVALID_AUTHORIZATION", "INVALID_FEE", "DUPLICATE_NULLIFIER",
         "UNKNOWN_ANCHOR", "ALREADY_CHECKPOINTED", "RESERVATION_CONFLICT", "CERTIFIED_CONFLICT",
         "BUSY", "CAPACITY_EXHAUSTED", "STORAGE_FAILURE", "SAFETY_HALT", "INVALID_CERTIFICATE",
         "NOT_FOUND", "UNAVAILABLE", "NOT_READY", "FAST_PATH_DISABLED", "LOCAL_AUTH_REQUIRED",
         "RECOVERY_GUARDED")


class Malformed(ValueError):
    def __init__(self):
        super().__init__("CHECKPOINT_MALFORMED")


class ApiError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__("API_" + code)


class Replay(NamedTuple):
    state_hash: bytes
    root: bytes
    tree_size: int
    engine_block_hash: bytes


class Checkpoint(NamedTuple):
    height: int
    block: bytes
    commit: bytes
    replay: Replay


class Page(NamedTuple):
    checkpoints: tuple[Checkpoint, ...]
    next_height: int
    tip_height: int


class Response(NamedTuple):
    page: Page | None
    code: str | None
    body_bytes: int

    def require_page(self):
        if self.code is not None:
            raise ApiError(self.code)
        return self.page


def is_checkpoint(request):
    return type(request) is dict and request.get("operation") in ("get_checkpoint", "stream_checkpoints")


def _need(condition):
    if not condition:
        raise Malformed()


def validate_headers(headers):
    """Accept an HTTPMessage or ordered pairs, preserving duplicate fields."""
    fields = list(headers.items()) if hasattr(headers, "items") else list(headers)
    types = [v.strip().lower() for k, v in fields if k.lower() == "content-type"]
    _need(types == [MEDIA_TYPE])
    _need(all(v.strip().lower() == "identity" for k, v in fields if k.lower() == "content-encoding"))


def decode(raw, request, headers):
    validate_headers(headers)
    return decode_frame(raw, request)


def decode_frame(raw, request):
    """Decode a retained frame after its transport has checked current headers."""
    _need(type(raw) is bytes and HEADER_BYTES <= len(raw) <= MAX_BODY and is_checkpoint(request))
    kind = 1 if request["operation"] == "get_checkpoint" else 2
    magic, actual_kind, status, count, code, reserved, next_height, tip = struct.unpack_from(">8sBBHHHQQ", raw)
    _need(magic == b"CECCHK1\0" and actual_kind == kind and reserved == 0)
    if status == 1:
        _need(count == 0 and next_height == 0 and tip == 0 and len(raw) == HEADER_BYTES and 1 <= code < len(CODES))
        return Response(None, CODES[code], len(raw))
    height = request.get("height" if kind == 1 else "from_height")
    limit = 1 if kind == 1 else request.get("limit")
    _need(type(height) is int and 1 <= height <= U64_MAX and type(limit) is int and 1 <= limit <= 16)
    _need(status == 0 and code == 0 and count <= limit and count <= (len(raw)-HEADER_BYTES)//RECORD_BYTES)
    if kind == 1:
        _need(count == 1 and next_height == 0 and tip == 0)
    records, position, expected = [], HEADER_BYTES, height
    for _ in range(count):
        _need(position + RECORD_BYTES <= len(raw))
        h, block_size, commit_size = struct.unpack_from(">QII", raw, position)
        _need(h == expected and block_size <= MAX_BLOCK and commit_size <= MAX_COMMIT)
        if kind == 2:
            _need(h <= tip and expected < U64_MAX)
            expected += 1
        replay = Replay(raw[position+16:position+48], raw[position+48:position+80],
                        struct.unpack_from(">Q", raw, position+80)[0], raw[position+88:position+120])
        position += RECORD_BYTES
        end = position + block_size + commit_size
        _need(end <= len(raw))
        records.append(Checkpoint(h, raw[position:position+block_size], raw[position+block_size:end], replay))
        position = end
    _need(position == len(raw))
    if kind == 2:
        _need(next_height == expected and (count != 0 or height > tip))
    return Response(Page(tuple(records), next_height, tip), None, len(raw))


def data(raw, request, headers):
    """Typed current operation value for ordinary tools; no envelope adapter."""
    page = decode(raw, request, headers).require_page()
    return page.checkpoints[0] if request["operation"] == "get_checkpoint" else page
