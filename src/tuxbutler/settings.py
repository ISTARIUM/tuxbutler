"""Broker settings the owner may change (root-only JSON file)."""

from __future__ import annotations

import json
import os
import threading

from .validate import IntRange

DEFAULT_RETENTION_DAYS = 30
RETENTION_DAYS = IntRange("days", 1, 3650)


class Settings:
    def __init__(self, path: str | None):
        self.path = path  # None: in memory only (tests)
        self._lock = threading.Lock()
        self._data = self._load()

    def _load(self) -> dict:
        if not self.path:
            return {}
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}

    @property
    def retention_days(self) -> int:
        try:
            return RETENTION_DAYS(self._data.get("audit_retention_days", DEFAULT_RETENTION_DAYS))
        except ValueError:
            return DEFAULT_RETENTION_DAYS

    def set_retention_days(self, days) -> int:
        days = RETENTION_DAYS(days)
        with self._lock:
            self._data["audit_retention_days"] = days
            self._save()
        return days

    def _save(self) -> None:
        if not self.path:
            return
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self._data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
