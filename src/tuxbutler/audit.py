"""Append-only JSONL audit log, one file per UTC day, deleted after the retention period
(spec §10.1)."""

from __future__ import annotations

import fcntl
import json
import os
import re
import struct
import sys
import threading
from collections import deque
from datetime import date, datetime, timedelta, timezone

FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_APPEND_FL = 0x00000020
_DAY_FILE = re.compile(r"audit-(\d{4}-\d{2}-\d{2})\.jsonl")


def _set_append_only(fd: int, on: bool) -> None:
    flags = struct.unpack("i", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("i", 0)))[0]
    new = flags | FS_APPEND_FL if on else flags & ~FS_APPEND_FL
    if new != flags:
        fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack("i", new))


class AuditLog:
    """Each day file is created 0600 and set append-only (chattr +a) on creation. Only the
    broker (root, CAP_LINUX_IMMUTABLE) lifts the flag again, to delete expired days."""

    def __init__(self, directory: str):
        self.dir = directory
        self._lock = threading.Lock()
        self._warned = False

    def path_for(self, day: date) -> str:
        return os.path.join(self.dir, f"audit-{day.isoformat()}.jsonl")

    def days(self) -> list[tuple[date, str]]:
        """Existing day files, oldest first."""
        try:
            names = os.listdir(self.dir)
        except FileNotFoundError:
            return []
        out = []
        for name in names:
            m = _DAY_FILE.fullmatch(name)
            if m:
                try:
                    out.append((date.fromisoformat(m.group(1)), os.path.join(self.dir, name)))
                except ValueError:
                    continue
        return sorted(out)

    def _open(self, path: str) -> int:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        except FileExistsError:
            return os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC)
        os.fchmod(fd, 0o600)
        try:
            _set_append_only(fd, True)
        except OSError as e:
            if not self._warned:
                print(f"audit: append-only attribute not set: {e}", file=sys.stderr)
                self._warned = True
        return fd

    def write(self, record: dict) -> None:
        now = datetime.now(timezone.utc)
        rec = {"ts": now.isoformat(timespec="milliseconds"), **record}
        # ASCII escapes: a lone surrogate from a client cannot break the write.
        line = json.dumps(rec, ensure_ascii=True, separators=(",", ":"), default=repr) + "\n"
        with self._lock:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            fd = self._open(self.path_for(now.date()))
            try:
                os.write(fd, line.encode())
                os.fsync(fd)
            finally:
                os.close(fd)

    def tail(self, n: int) -> list[dict]:
        """Last n records, reading day files from the newest back."""
        lines: deque[str] = deque()
        for _, path in reversed(self.days()):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    lines.extendleft(reversed(deque(f, maxlen=n - len(lines))))
            except FileNotFoundError:
                continue
            if len(lines) >= n:
                break
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def purge(self, keep_days: int, today: date | None = None) -> list[str]:
        """Delete day files older than `keep_days` days (today counts as day 1)."""
        today = today or datetime.now(timezone.utc).date()
        cutoff = today - timedelta(days=keep_days - 1)
        removed = []
        with self._lock:
            for day, path in self.days():
                if day >= cutoff:
                    break
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        _set_append_only(fd, False)
                    except OSError:
                        pass  # flag never set (filesystem without support)
                    finally:
                        os.close(fd)
                    os.unlink(path)
                    removed.append(os.path.basename(path))
                except OSError as e:
                    print(f"audit: cannot delete {path}: {e}", file=sys.stderr)
        return removed
