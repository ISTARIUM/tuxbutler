"""Newline-delimited JSON on all sockets (spec §4.3)."""

from __future__ import annotations

import json

PROTOCOL_VERSION = 1
MAX_LINE = 64 * 1024
# Chat and butler sockets: a butler call can carry a whole 64 KiB config file, and JSON
# escaping (ensure_ascii) grows text up to 6x. Broker sockets keep MAX_LINE.
BUTLER_MAX_LINE = 512 * 1024


class ProtocolError(ValueError):
    pass


def encode(msg: dict) -> bytes:
    return json.dumps(msg, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"


def decode(line: bytes, require_id: bool = True, max_len: int = MAX_LINE) -> dict:
    if len(line) > max_len:
        raise ProtocolError("message too long")
    try:
        msg = json.loads(line)
    except (ValueError, UnicodeDecodeError) as e:
        raise ProtocolError("invalid JSON") from e
    if not isinstance(msg, dict):
        raise ProtocolError("message must be an object")
    if not isinstance(msg.get("type"), str):
        raise ProtocolError("missing type")
    if require_id and (not isinstance(msg.get("id"), (str, int)) or isinstance(msg.get("id"), bool)):
        raise ProtocolError("missing id")
    return msg
