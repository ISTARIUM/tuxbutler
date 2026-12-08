"""Argument validators (spec §5.2). Every value that reaches an argv has passed one of these."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path


class ValidationError(ValueError):
    pass


DATA_ROOTS = ("/home", "/root", "/media", "/mnt", "/run/media", "/run/user")
ZONEINFO = Path("/usr/share/zoneinfo")


def is_data_path(path: str) -> bool:
    """True if `path` points into a location that holds user data."""
    norm = "/" + posixpath.normpath("/" + path).lstrip("/")
    return any(norm == root or norm.startswith(root + "/") for root in DATA_ROOTS)


class Pattern:
    """String that must match `regex` completely. No leading dash, so it can never be an option."""

    def __init__(self, what: str, regex: str, max_len: int = 128):
        self.what = what
        self.rx = re.compile(regex)
        self.max_len = max_len

    def __call__(self, value):
        if not isinstance(value, str):
            raise ValidationError(f"{self.what}: expected a string")
        if len(value) > self.max_len or not self.rx.fullmatch(value):
            raise ValidationError(f"invalid {self.what}")
        return value


class OneOf:
    def __init__(self, what: str, choices):
        self.what = what
        self.choices = tuple(choices)

    def __call__(self, value):
        if value not in self.choices:
            raise ValidationError(f"{self.what} must be one of: {', '.join(self.choices)}")
        return value


class IntRange:
    def __init__(self, what: str, lo: int, hi: int):
        self.what, self.lo, self.hi = what, lo, hi

    def __call__(self, value):
        if not isinstance(value, int) or isinstance(value, bool) or not self.lo <= value <= self.hi:
            raise ValidationError(f"{self.what} must be an integer {self.lo}..{self.hi}")
        return value


APT_PACKAGE = Pattern("apt package name", r"[a-z0-9][a-z0-9+.-]{1,99}")
FLATPAK_APP = Pattern("Flatpak app id", r"[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){2,}", 255)
SNAP_NAME = Pattern("snap name", r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?")
PACKAGE_ANY = Pattern("package name", r"[A-Za-z0-9][A-Za-z0-9+._-]{0,254}", 255)
SEARCH_QUERY = Pattern("search term", r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,63}", 64)
PPA = Pattern("PPA", r"ppa:[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}")
HOSTNAME = Pattern("hostname", r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", 63)
_TIMEZONE = Pattern("timezone", r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9][A-Za-z0-9_+-]*){0,2}", 64)
_UNIT = Pattern("unit name", r"[A-Za-z0-9][A-Za-z0-9:_.@\\-]{0,200}\.(?:service|socket|timer|path)", 256)
UNIT_SUFFIXES = (".service", ".socket", ".timer", ".path")
_OTHER_UNIT_TYPES = (".target", ".mount", ".automount", ".swap", ".slice", ".scope", ".device")


def timezone(value):
    _TIMEZONE(value)
    if not (ZONEINFO / value).is_file():
        raise ValidationError("unknown timezone")
    return value


def unit_name(value):
    """systemd unit; a bare name means `.service`."""
    if isinstance(value, str) and not value.endswith(UNIT_SUFFIXES + _OTHER_UNIT_TYPES):
        value += ".service"
    return _UNIT(value)
