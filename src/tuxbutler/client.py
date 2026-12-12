"""Blocking client for the broker sockets."""

from __future__ import annotations

import grp
import itertools
import os
import pwd
import socket
import threading
from typing import Callable

from .protocol import MAX_LINE, PROTOCOL_VERSION, decode, encode


GROUP = "tuxbutler-users"


def access_hint() -> str:
    """Why a socket connect got EACCES, in words the user can act on."""
    user = pwd.getpwuid(os.getuid()).pw_name
    try:
        g = grp.getgrnam(GROUP)
    except KeyError:
        return f"the group {GROUP} does not exist; tuxbutler is not installed."
    if g.gr_gid in os.getgroups():
        return f"your account is in {GROUP}, but the socket still refused you; check the install."
    if user in g.gr_mem:
        return (f"your account {user} is in {GROUP}, but this session started before that. "
                f"Reboot (logging out is often not enough on Ubuntu), or for now run: "
                f"sg {GROUP} -c 'tuxbutler chat'")
    return f"your account {user} is not in the group {GROUP}: sudo usermod -aG {GROUP} {user}, then reboot."


class Client:
    def __init__(self, path: str, timeout: float | None = None, max_line: int = MAX_LINE):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(path)
        self.f = self.sock.makefile("rwb")
        self.max_line = max_line
        self._ids = itertools.count(1)
        # request() may be iterating in one thread while another replies (butler results).
        self._wlock = threading.Lock()

    def send(self, type: str, **payload) -> int:
        """Write one message without waiting for an answer. Thread-safe. Returns its id."""
        with self._wlock:
            mid = next(self._ids)
            self.f.write(encode({"id": mid, "type": type, **payload}))
            self.f.flush()
        return mid

    def request(self, type: str, on_event: Callable[[dict], None] | None = None, **payload) -> dict:
        mid = self.send(type, **payload)
        for line in self.f:
            msg = decode(line, require_id=False, max_len=self.max_line) if line.strip() else None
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
