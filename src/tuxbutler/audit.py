"""Append-only JSONL audit log (spec §10.1)."""

from __future__ import annotations

import fcntl
import json
import os
import struct
import sys
from collections import deque
from datetime import datetime, timezone

FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_APPEND_FL = 0x00000020


class AuditLog:
    def __init__(self, path: str):
        self.path = path

    def prepare(self) -> None:
        """Create the log root-only and set the append-only attribute (chattr +a) if supported."""
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            flags = struct.unpack("i", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("i", 0)))[0]
            if not flags & FS_APPEND_FL:
                fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack("i", flags | FS_APPEND_FL))
        except OSError as e:
            print(f"audit: append-only attribute not set: {e}", file=sys.stderr)
        finally:
            os.close(fd)

    def write(self, record: dict) -> None:
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **record}
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def tail(self, n: int) -> list[dict]:
        try:
            with open(self.path, encoding="utf-8") as f:
                lines = deque(f, maxlen=n)
        except FileNotFoundError:
            return []
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out
