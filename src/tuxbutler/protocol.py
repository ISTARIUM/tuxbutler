"""Newline-delimited JSON on all sockets (spec §4.3)."""

from __future__ import annotations

import json

PROTOCOL_VERSION = 1
MAX_LINE = 64 * 1024


class ProtocolError(ValueError):
    pass


def encode(msg: dict) -> bytes:
    return json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def decode(line: bytes, require_id: bool = True) -> dict:
    if len(line) > MAX_LINE:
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
