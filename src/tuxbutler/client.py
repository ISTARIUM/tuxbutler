"""Blocking client for the broker sockets."""

from __future__ import annotations

import itertools
import socket
from typing import Callable

from .protocol import PROTOCOL_VERSION, decode, encode


class Client:
    def __init__(self, path: str, timeout: float | None = None):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(path)
        self.f = self.sock.makefile("rwb")
        self._ids = itertools.count(1)

    def request(self, type: str, on_event: Callable[[dict], None] | None = None, **payload) -> dict:
        mid = next(self._ids)
        self.f.write(encode({"id": mid, "type": type, **payload}))
        self.f.flush()
        for line in self.f:
            msg = decode(line, require_id=False) if line.strip() else None
            if msg is None:
                continue
            if msg.get("id") is None and msg["type"] == "error":
                return msg
            if msg.get("id") != mid:
                continue
            if msg["type"] == "event":
                if on_event:
                    on_event(msg)
                continue
            return msg
        raise ConnectionError("connection closed by broker")

    def hello(self) -> dict:
        return self.request("hello", version=PROTOCOL_VERSION)

    def close(self) -> None:
        self.f.close()
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
