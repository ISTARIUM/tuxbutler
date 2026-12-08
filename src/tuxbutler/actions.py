"""Broker whitelist v1 (spec §5.2). An action that is not defined here does not exist."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from . import validate as v
from .validate import ValidationError

READ, CHANGE, CONFIRM, NEVER = "read", "change", "confirm", "never"

# Lowest UID of a human account (Ubuntu default, /etc/login.defs UID_MIN).
OWNER_UID_MIN = 1000
NOBODY_UID = 65534


@dataclass(frozen=True)
class Param:
    check: Callable[[Any], Any]
    required: bool = True
    default: Any = None


@dataclass(frozen=True)
class Step:
    argv: tuple[str, ...]
    optional: bool = False  # skipped if the tool is not installed (e.g. no snapd)


@dataclass(frozen=True)
class Action:
    name: str
    tier: str | Callable[[dict], str]
    build: Callable[[dict], list[Step]]
    params: dict[str, Param] = field(default_factory=dict)
    refine: Callable[[dict], None] | None = None  # cross-field checks after per-field validation
    post: Callable[[str], str] | None = None  # filters output before it leaves the broker
    timeout: int = 120

    def validate(self, args) -> dict:
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise ValidationError("args must be an object")
        unknown = sorted(set(args) - set(self.params))
        if unknown:
            raise ValidationError("unknown argument(s): " + ", ".join(unknown))
        clean = {}
        for key, p in self.params.items():
            if args.get(key) is not None:
                clean[key] = p.check(args[key])
            elif p.required:
                raise ValidationError(f"missing argument: {key}")
            else:
                clean[key] = p.default
        if self.refine:
            self.refine(clean)
        return clean

    def tier_for(self, args: dict) -> str:
        return self.tier(args) if callable(self.tier) else self.tier


# --- packages ---------------------------------------------------------------

SOURCES = ("apt", "flatpak", "snap")
SOURCE = v.OneOf("source", SOURCES)
_NAME_BY_SOURCE = {"apt": v.APT_PACKAGE, "flatpak": v.FLATPAK_APP, "snap": v.SNAP_NAME}
PKG_PARAMS = {"name": Param(v.PACKAGE_ANY), "source": Param(SOURCE)}
APT_GET = ("apt-get", "-y", "-q",
           "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold")
FLATPAK = ("flatpak", "--system")


def _name_matches_source(a):
    _NAME_BY_SOURCE[a["source"]](a["name"])


def _pkg_search(a):
    q = a["query"]
    return [Step(("apt-cache", "search", "--names-only", q), optional=True),
            Step((*FLATPAK, "search", "--columns=application,name,version", q), optional=True),
            Step(("snap", "find", q), optional=True)]


def _pkg_info(a):
    n = a["name"]
    return [{"apt": Step(("apt-cache", "show", n)),
             "flatpak": Step((*FLATPAK, "remote-info", "flathub", n)),
             "snap": Step(("snap", "info", n))}[a["source"]]]


def _pkg_list_installed(a):
    steps = {"apt": Step(("dpkg-query", "-W", "-f=${Package} ${Version}\\n"), optional=True),
             "flatpak": Step((*FLATPAK, "list", "--app", "--columns=application,version"), optional=True),
             "snap": Step(("snap", "list"), optional=True)}
    return [steps[a["source"]]] if a["source"] else list(steps.values())


def _pkg_updates(a):
    return [Step(("apt", "list", "--upgradable"), optional=True),
            Step((*FLATPAK, "remote-ls", "--updates", "--app"), optional=True),
            Step(("snap", "refresh", "--list"), optional=True)]


def _pkg_install(a):
    n = a["name"]
    return {"apt": [Step(("apt-get", "update", "-q")), Step((*APT_GET, "install", n))],
            "flatpak": [Step((*FLATPAK, "install", "-y", "--noninteractive", "flathub", n))],
            "snap": [Step(("snap", "install", n))]}[a["source"]]


def _pkg_remove(a):
    n = a["name"]
    return [{"apt": Step((*APT_GET, "remove", n)),
             "flatpak": Step((*FLATPAK, "uninstall", "-y", "--noninteractive", n)),
             "snap": Step(("snap", "remove", n))}[a["source"]]]


def _pkg_upgrade_all(a):
    return [Step(("apt-get", "update", "-q")),
            Step((*APT_GET, "upgrade")),
            Step((*FLATPAK, "update", "-y", "--noninteractive"), optional=True),
            Step(("snap", "refresh"), optional=True)]


# --- services ---------------------------------------------------------------

# Never touched by the agent. Checked against every alias of the requested unit.
PROTECTED_UNITS = frozenset({
    "apparmor.service", "auditd.service", "dbus.service", "polkit.service",
    "systemd-journald.service", "systemd-logind.service", "snapperd.service",
    "snapper-timeline.timer", "snapper-cleanup.timer",
})
PROTECTED_PREFIXES = ("tuxbutler-", "user@", "user-runtime-dir@")
# Restart allowed with owner approval; any other verb is never.
RESTART_WITH_CONFIRM = frozenset({
    "display-manager.service", "gdm.service", "gdm3.service", "sddm.service",
    "lightdm.service", "NetworkManager.service",
})


def unit_aliases(unit: str) -> set[str]:
    """All names of `unit` (systemd aliases), so `gdm3` cannot sneak past `display-manager`."""
    try:
        out = subprocess.run(["systemctl", "show", "--property=Id,Names", "--value", "--", unit],
                             capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    return {unit, *out.split()}


def _svc_tier(verb):
    def tier(a):
        names = unit_aliases(a["unit"])
        if names & RESTART_WITH_CONFIRM:
            return CONFIRM if verb == "restart" else NEVER
        if names & PROTECTED_UNITS or any(n.startswith(PROTECTED_PREFIXES) for n in names):
            return NEVER
        return CHANGE
    return tier


def _svc(verb):
    return lambda a: [Step(("systemctl", verb, "--", a["unit"]))]


# --- logs, hardware, disk, network ---------------------------------------------

def _journal(a):
    argv = ["journalctl", "--system", "--no-pager", "-o", "json", "-n", str(a["lines"])]
    if a["unit"]:
        argv += ["-u", a["unit"]]
    if a["priority"]:
        argv += ["-p", a["priority"]]
    return [Step(tuple(argv))]


def journal_filter(text: str) -> str:
    """Keep only entries from system UIDs; owner processes never leave the broker (spec §6.4)."""
    out = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        uid = e.get("_UID")
        if uid is not None:
            if not str(uid).isdigit():
                continue
            if OWNER_UID_MIN <= int(uid) != NOBODY_UID:
                continue
        msg = e.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        try:
            ts = datetime.fromtimestamp(int(e["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
            stamp = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (KeyError, ValueError):
            stamp = "?"
        src = e.get("_SYSTEMD_UNIT") or e.get("SYSLOG_IDENTIFIER") or "?"
        out.append(f"{stamp} {src}: {msg}")
    return "\n".join(out)


def drop_data_mounts(text: str) -> str:
    """df output without lines for mount points in data locations."""
    return "\n".join(l for l in text.splitlines() if not v.is_data_path(l.split(" ", 1)[0])
                     or not l.startswith("/"))


PRIORITY = v.OneOf("priority", ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"))


def _a(name, tier, build, params=None, **kw) -> Action:
    return Action(name, tier, build, params or {}, **kw)


ACTIONS: dict[str, Action] = {a.name: a for a in [
    # packages
    _a("pkg.search", READ, _pkg_search, {"query": Param(v.SEARCH_QUERY)}),
    _a("pkg.info", READ, _pkg_info, PKG_PARAMS, refine=_name_matches_source),
    _a("pkg.list_installed", READ, _pkg_list_installed,
       {"source": Param(SOURCE, required=False)}),
    _a("pkg.updates", READ, _pkg_updates, timeout=300),
    _a("pkg.install", CHANGE, _pkg_install, PKG_PARAMS, refine=_name_matches_source, timeout=1800),
    _a("pkg.remove", CHANGE, _pkg_remove, PKG_PARAMS, refine=_name_matches_source, timeout=900),
    _a("pkg.upgrade_all", CHANGE, _pkg_upgrade_all, timeout=3600),
    _a("pkg.purge", CONFIRM, lambda a: [Step((*APT_GET, "purge", a["name"]))],
       {"name": Param(v.APT_PACKAGE)}, timeout=900),
    _a("pkg.autoremove", CONFIRM,
       lambda a: [Step((*APT_GET, "autoremove")),
                  Step((*FLATPAK, "uninstall", "--unused", "-y", "--noninteractive"), optional=True)],
       timeout=900),
    _a("pkg.add_repo", CONFIRM, lambda a: [Step(("add-apt-repository", "-y", a["ppa"]))],
       {"ppa": Param(v.PPA)}, timeout=300),
    # services
    _a("svc.status", READ,
       lambda a: [Step(("systemctl", "status", "--no-pager", "--lines=0", "--", a["unit"]))],
       {"unit": Param(v.unit_name)}),
    _a("svc.list_failed", READ,
       lambda a: [Step(("systemctl", "list-units", "--failed", "--no-pager", "--plain"))]),
    *[_a(f"svc.{verb}", _svc_tier(verb), _svc(verb), {"unit": Param(v.unit_name)})
      for verb in ("start", "stop", "restart", "enable", "disable")],
    # logs
    _a("log.system", READ, _journal,
       {"lines": Param(v.IntRange("lines", 1, 1000), required=False, default=200),
        "unit": Param(v.unit_name, required=False),
        "priority": Param(PRIORITY, required=False)},
       post=journal_filter),
    # hardware
    _a("hw.info", READ, lambda a: [
        Step(("lspci",), optional=True),
        Step(("lsusb",), optional=True),
        Step(("lsblk", "-e", "7", "-o", "NAME,SIZE,TYPE,FSTYPE,MODEL,TRAN")),
    ]),
    _a("hw.drivers_list", READ, lambda a: [Step(("ubuntu-drivers", "list"), optional=True)]),
    _a("hw.driver_install", CONFIRM, lambda a: [Step(("ubuntu-drivers", "install"))], timeout=1800),
    # disk
    _a("disk.usage", READ, lambda a: [Step((
        "df", "-h", "--output=target,fstype,size,used,avail,pcent",
        "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-x", "efivarfs"))],
       post=drop_data_mounts),
    _a("disk.clean_caches", CHANGE, lambda a: [
        Step(("apt-get", "clean")),
        Step(("journalctl", "--vacuum-time=4weeks")),
    ]),
    # network
    _a("net.status", READ, lambda a: [
        Step(("nmcli", "-t", "-f", "STATE,CONNECTIVITY", "general", "status"), optional=True),
        Step(("nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"), optional=True),
    ]),
    # settings
    _a("sys.timezone", CHANGE, lambda a: [Step(("timedatectl", "set-timezone", a["timezone"]))],
       {"timezone": Param(v.timezone)}),
    _a("sys.hostname", CHANGE, lambda a: [Step(("hostnamectl", "set-hostname", a["hostname"]))],
       {"hostname": Param(v.HOSTNAME)}),
    # power
    _a("power.reboot", CONFIRM, lambda a: [Step(("systemctl", "reboot"))]),
]}
