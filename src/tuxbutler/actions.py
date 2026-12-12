"""Broker whitelist v1 (spec §5.2). An action that is not defined here does not exist."""

from __future__ import annotations

import json
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from . import validate as v
from .validate import ValidationError

READ, CHANGE, CONFIRM, NEVER = "read", "change", "confirm", "never"
# Free root command outside the whitelist: owner click plus password, run in a cage (concept-butler §4).
ELEVATED = "elevated"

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
    build: Callable[[dict], list[Step]] | None
    params: dict[str, Param] = field(default_factory=dict)
    refine: Callable[[dict], None] | None = None  # cross-field checks after per-field validation
    post: Callable[[str], str] | None = None  # filters output before it leaves the broker
    timeout: int = 120
    run: Callable[[dict], str] | None = None  # broker-internal action instead of argv steps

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


# --- system queries ---------------------------------------------------------

QUERY_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


def system_query(argv: list[str]) -> str:
    """Read-only lookup during validation (unit ids, package plans). Empty on any failure."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False,
                              env=QUERY_ENV, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


# --- packages ---------------------------------------------------------------

SOURCES = ("apt", "flatpak", "snap")
SOURCE = v.OneOf("source", SOURCES)
_NAME_BY_SOURCE = {"apt": v.APT_PACKAGE, "flatpak": v.FLATPAK_APP, "snap": v.SNAP_NAME}
PKG_PARAMS = {"name": Param(v.PACKAGE_ANY), "source": Param(SOURCE)}
APT_GET = ("apt-get", "-y", "-q",
           "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold")
FLATPAK = ("flatpak", "--system")

# Never removed by the agent, not even as a side effect of removing something else.
PROTECTED_APT = frozenset({
    "apparmor", "auditd", "libaudit1", "libaudit-common", "systemd", "systemd-sysv", "libsystemd0",
    "dbus", "dbus-daemon", "dbus-broker", "polkitd", "pkexec", "sudo", "login", "passwd",
    "apt", "dpkg", "libc6", "init", "base-files", "coreutils", "bash", "python3", "python3-minimal",
    "gdm3", "sddm", "lightdm", "gnome-shell", "ubuntu-desktop", "ubuntu-desktop-minimal",
    "network-manager", "grub-common", "grub2-common", "grub-pc", "grub-efi-amd64",
    "grub-efi-amd64-signed", "shim-signed", "linux-generic", "linux-image-generic",
    "linux-generic-hwe-24.04", "linux-image-generic-hwe-24.04", "linux-firmware",
    "snapd", "flatpak", "snapper", "cryptsetup", "lvm2", "tuxbutler",
})
PROTECTED_SNAPS = frozenset({"snapd", "bare", "core", "core18", "core20", "core22", "core24"})


def protected_apt() -> frozenset[str]:
    """Static list plus the running kernel (old kernels may go, the booted one never)."""
    rel = os.uname().release
    return PROTECTED_APT | {f"linux-image-{rel}", f"linux-modules-{rel}",
                            f"linux-modules-extra-{rel}"}


def apt_available(name: str) -> bool:
    """Exact package name known to apt. apt-get would otherwise read `.` as a regex and a
    trailing `+`/`-` as install/remove, so `gnome-shell.` or `vlc-` never reach it."""
    return name in system_query(["apt-cache", "pkgnames", name]).split()


def apt_installed(name: str) -> bool:
    out = system_query(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\n", name])
    for line in out.splitlines():
        pkg, _, status = line.partition("\t")
        if pkg == name and status.startswith("ii"):
            return True
    return False


def apt_plan(verb: str, *names: str) -> list[str]:
    """Packages apt-get would remove (simulation, nothing changes)."""
    out = system_query(["apt-get", "-s", "-q", verb, *names])
    return sorted({l.split()[1] for l in out.splitlines() if l.startswith(("Remv ", "Purg "))})


def _plan_removal(a, verb, names=()):
    removes = apt_plan(verb, *names)
    if names and not removes:
        raise ValidationError("apt: simulation shows nothing to remove")
    a["removes"] = removes


def _refine_pkg(a):
    _NAME_BY_SOURCE[a["source"]](a["name"])


def _refine_install(a):
    _refine_pkg(a)
    if a["source"] == "apt" and not apt_available(a["name"]):
        raise ValidationError("apt: no package with exactly this name")


def _refine_apt_removal(a, verb):
    if not apt_installed(a["name"]):
        raise ValidationError("apt: no installed package with exactly this name")
    _plan_removal(a, verb, (a["name"],))


def _refine_remove(a):
    _refine_pkg(a)
    if a["source"] == "apt":
        _refine_apt_removal(a, "remove")


def _removal_tier(base):
    """NEVER if a protected package would go; CONFIRM if more than the named package goes."""
    def tier(a):
        if a.get("source") == "snap" and a["name"] in PROTECTED_SNAPS:
            return NEVER
        removes = a.get("removes")
        if removes is None:
            return base
        if set(removes) & protected_apt():
            return NEVER
        if base == CHANGE and removes != [a["name"]]:
            return CONFIRM  # takes other packages with it: the owner sees the list
        return base
    return tier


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
    # --no-remove: apt aborts instead of removing conflicting packages on the side.
    return {"apt": [Step(("apt-get", "update", "-q")), Step((*APT_GET, "--no-remove", "install", n))],
            "flatpak": [Step((*FLATPAK, "install", "-y", "--noninteractive", "flathub", n))],
            "snap": [Step(("snap", "install", n))]}[a["source"]]


def _pkg_remove(a):
    n = a["name"]
    return [{"apt": Step((*APT_GET, "remove", n)),
             "flatpak": Step((*FLATPAK, "uninstall", "-y", "--noninteractive", n)),
             "snap": Step(("snap", "remove", n))}[a["source"]]]


def _pkg_upgrade_all(a):
    return [Step(("apt-get", "update", "-q")),
            Step((*APT_GET, "--no-remove", "upgrade")),
            Step((*FLATPAK, "update", "-y", "--noninteractive"), optional=True),
            Step(("snap", "refresh"), optional=True)]


# --- services ---------------------------------------------------------------

# Allowlist (spec §5.2): a unit not listed here cannot be started, stopped, enabled or
# disabled. Keys are canonical systemd ids, so an alias lands on the same entry. Leaf
# services only, so stopping one takes nothing protected down with it. No templates (`@`).
_ALL = dict.fromkeys(("start", "stop", "restart", "enable", "disable"), CHANGE)
_GUARD = {**_ALL, "stop": CONFIRM, "disable": CONFIRM}  # switching it off lowers protection
_REMOTE = {**_ALL, "start": CONFIRM, "enable": CONFIRM}  # switching it on opens access
_RESTART_CONFIRM = {"restart": CONFIRM}
SERVICE_POLICY: dict[str, dict[str, str]] = {
    "bluetooth.service": _ALL,
    "cups.service": _ALL,
    "cups-browsed.service": _ALL,
    "avahi-daemon.service": _ALL,
    "ModemManager.service": _ALL,
    "power-profiles-daemon.service": _ALL,
    "thermald.service": _ALL,
    "tlp.service": _ALL,
    "fwupd.service": _ALL,
    "fstrim.timer": _ALL,
    "systemd-timesyncd.service": {"restart": CHANGE},
    "snapd.service": {"restart": CHANGE},
    "apt-daily.timer": _GUARD,
    "apt-daily-upgrade.timer": _GUARD,
    "unattended-upgrades.service": _GUARD,
    "ufw.service": _GUARD,
    "ssh.service": _REMOTE,
    "NetworkManager.service": _RESTART_CONFIRM,
    "gdm.service": _RESTART_CONFIRM,
    "sddm.service": _RESTART_CONFIRM,
    "lightdm.service": _RESTART_CONFIRM,
}


def unit_id(unit: str) -> str:
    """Canonical id of `unit`, so `gdm3` or `display-manager` resolve to `gdm.service`."""
    out = system_query(["systemctl", "show", "--property=Id", "--value", "--", unit]).strip()
    return out or unit


def _canonical_unit(a):
    a["unit"] = unit_id(a["unit"])


def _svc_tier(verb):
    return lambda a: SERVICE_POLICY.get(a["unit"], {}).get(verb, NEVER)


def _svc(verb):
    return lambda a: [Step(("systemctl", verb, "--", a["unit"]))]


# Plain state, no process tree: `systemctl status` lists command lines (spec §6.4).
SVC_PROPERTIES = ("Id,Description,LoadState,ActiveState,SubState,UnitFileState,Result,"
                  "ActiveEnterTimestamp,NRestarts,ExecMainStatus")


# --- logs, hardware, disk, network ---------------------------------------------

def _journal(a):
    argv = ["journalctl", "--system", "--no-pager", "-o", "json", "-n", str(a["lines"])]
    if a["unit"]:
        argv += ["-u", a["unit"]]
    if a["priority"]:
        argv += ["-p", a["priority"]]
    return [Step(tuple(argv))]


# Any of these naming an owner account marks the entry as the owner's: cron jobs run as
# root but carry the owner's login uid, logind and polkit log about owner sessions.
_UID_FIELDS = ("_UID", "_AUDIT_LOGINUID", "_SYSTEMD_OWNER_UID", "OBJECT_UID",
               "OBJECT_AUDIT_LOGINUID", "USER_ID")
_UNSET_UID = 4294967295  # loginuid of processes never started from a login
# Programs whose messages quote what a person ran, opened or logged in as.
PERSONAL_IDENTIFIERS = frozenset({
    "CRON", "cron", "anacron", "sudo", "su", "pkexec", "polkitd", "login", "sshd",
    "gdm-password]", "gdm-autologin]", "gdm-session-worker", "gnome-keyring-daemon",
    "systemd-logind", "at", "atd",
})


def _owner_uid(value) -> bool:
    s = str(value)
    if not s.isdigit():
        return True  # unparsable: treat as personal
    uid = int(s)
    return OWNER_UID_MIN <= uid != NOBODY_UID and uid != _UNSET_UID


def journal_filter(text: str) -> str:
    """Keep only entries of system processes; nothing about owner activity leaves the
    broker (spec §6.4)."""
    out = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        if any(f in e and _owner_uid(e[f]) for f in _UID_FIELDS):
            continue
        if "_SYSTEMD_USER_UNIT" in e or "_SYSTEMD_USER_SLICE" in e:
            continue
        if e.get("SYSLOG_IDENTIFIER") in PERSONAL_IDENTIFIERS or e.get("_COMM") in PERSONAL_IDENTIFIERS:
            continue
        msg = e.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        try:
            ts = datetime.fromtimestamp(int(e["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
            stamp = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (KeyError, ValueError, TypeError):
            stamp = "?"
        src = e.get("_SYSTEMD_UNIT") or e.get("SYSLOG_IDENTIFIER") or "?"
        out.append(f"{stamp} {src}: {msg}")
    return "\n".join(out)


# Mount points the agent may see. Everything else (a Windows partition under /windows, a
# data disk under /data) stays hidden, wherever it is mounted.
SYSTEM_MOUNTS = frozenset({"/", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/var/log",
                           "/var/lib", "/var/cache", "/tmp", "/opt", "/srv"})


def system_mounts_only(text: str) -> str:
    """df output reduced to system mount points (header and step lines kept)."""
    return "\n".join(l for l in text.splitlines()
                     if not l.startswith("/") or l.split(" ", 1)[0] in SYSTEM_MOUNTS)


PRIORITY = v.OneOf("priority", ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"))


# --- elevated ---------------------------------------------------------------

class Text(v.Pattern):
    """Free text shown verbatim to the owner: printable only (no escape codes that could
    redraw the approval prompt), newline and tab only where `multiline` allows them.
    Nothing that hides part of the text from a reader either: no format characters (bidi
    overrides, zero-width), no long blank stretches, no long space runs mid-line that push
    the rest past the edge of the view."""

    MAX_BLANK_LINES = 2
    MAX_SPACE_RUN = 8

    def __init__(self, what: str, max_len: int, multiline: bool):
        super().__init__(what, r".*", max_len)
        self.extra = "\n\t" if multiline else ""

    def __call__(self, value):
        if not isinstance(value, str):
            raise ValidationError(f"{self.what}: expected a string")
        if not 1 <= len(value) <= self.max_len:
            raise ValidationError(f"{self.what} must be 1..{self.max_len} characters")
        # isprintable() already refuses Cf; spelled out because this is what hides text.
        if any(unicodedata.category(c) == "Cf" for c in value):
            raise ValidationError(f"{self.what}: invisible format characters are not allowed")
        if not all(c.isprintable() or c in self.extra for c in value):
            raise ValidationError(f"{self.what}: control characters are not allowed")
        blank = 0
        for line in value.split("\n"):
            blank = blank + 1 if not line.strip() else 0
            if blank > self.MAX_BLANK_LINES:
                raise ValidationError(f"{self.what}: more than {self.MAX_BLANK_LINES} blank lines in a row")
            if " " * (self.MAX_SPACE_RUN + 1) in line.lstrip(" \t"):
                raise ValidationError(f"{self.what}: more than {self.MAX_SPACE_RUN} spaces in a row "
                                      "after the indentation")
        return value


ELEVATED_COMMAND = Text("shell command, run as root by bash", 2000, multiline=True)
ELEVATED_REASON = Text("why this command is needed, in plain words", 500, multiline=False)

# Guard rail against obvious mistakes, NOT the security boundary: bash can spell any of
# these in ways no pattern catches (quotes, variables, base64). What actually fences an
# elevated command is the owner's password and the cage (broker.cage_argv). This list only
# turns away the plain cases before the owner is even asked.
_NEVER_WORDS = (
    # partitions, filesystems, volumes
    "fdisk", "sfdisk", "gdisk", "sgdisk", "parted", "wipefs", r"mkfs[\w.]*", "mkswap", "dd",
    "cryptsetup", r"lvm\w*",
    r"(?:lv|vg|pv)(?:create|remove|extend|reduce|resize|change|convert|rename|s|scan|display|"
    r"move|ck|import|export|merge|split|cfgbackup|cfgrestore|mknodes)",
    # boot, firmware, TPM, Secure Boot
    "efibootmgr", "mokutil", "fwupdmgr", r"tpm2_\w*", "grub-install", "update-grub", "bootctl",
    # users and passwords, privilege tools
    "useradd", "usermod", "userdel", "passwd", "chpasswd", "adduser", "deluser", "gpasswd",
    "visudo", "sudo", "su", "pkexec",
    # tuxbutler's own fences
    "aa-disable", "aa-complain", "apparmor_parser", "systemctl", "mount", "umount",
    "insmod", "rmmod", "modprobe",
)
_NEVER = re.compile(r"(?<![\w-])(?:" + "|".join(_NEVER_WORDS) + r")(?![\w-])|tuxbutler",
                    re.IGNORECASE)


def elevated_refused(command: str) -> bool:
    return _NEVER.search(command) is not None


def _refine_elevated(a):
    if elevated_refused(a["command"]):
        raise ValidationError("protected")


def elevated_argv(command: str) -> tuple[str, ...]:
    """What runs inside the cage. The broker wraps it (broker.cage_argv), never runs it bare.
    `--` ends bash's options, so a command starting with a dash stays a command."""
    return ("/bin/bash", "-c", "--", command)


def _elevated(a):
    return [Step(elevated_argv(a["command"]))]


# --- self-update (spec §12.1) -------------------------------------------------------------
# No arguments: source, version and the autoupdate switch are never the agent's to choose.
TUXBUTLER_CLI = "/usr/lib/tuxbutler/bin/tuxbutler"
# Runs `tuxbutler update` in manual mode, whatever the autoupdate switch says. --no-block:
# the update restarts the broker, which must not sit waiting for it.
UPDATE_NOW_UNIT = "tuxbutler-update-now.service"


def _update_started(text: str) -> str:
    return (text + "\nUpdate started in the background. When it finishes, the services restart "
            "(this chat ends); the owner sees the result the next time chat or app opens.")


def _a(name, tier, build, params=None, **kw) -> Action:
    return Action(name, tier, build, params or {}, **kw)


ACTIONS: dict[str, Action] = {a.name: a for a in [
    # packages
    _a("pkg.search", READ, _pkg_search, {"query": Param(v.SEARCH_QUERY)}),
    _a("pkg.info", READ, _pkg_info, PKG_PARAMS, refine=_refine_pkg),
    _a("pkg.list_installed", READ, _pkg_list_installed,
       {"source": Param(SOURCE, required=False)}),
    _a("pkg.updates", READ, _pkg_updates, timeout=300),
    _a("pkg.install", CHANGE, _pkg_install, PKG_PARAMS, refine=_refine_install, timeout=1800),
    _a("pkg.remove", _removal_tier(CHANGE), _pkg_remove, PKG_PARAMS, refine=_refine_remove,
       timeout=900),
    _a("pkg.upgrade_all", CHANGE, _pkg_upgrade_all, timeout=3600),
    _a("pkg.purge", _removal_tier(CONFIRM), lambda a: [Step((*APT_GET, "purge", a["name"]))],
       {"name": Param(v.APT_PACKAGE)}, refine=lambda a: _refine_apt_removal(a, "purge"),
       timeout=900),
    _a("pkg.autoremove", _removal_tier(CONFIRM),
       lambda a: [Step((*APT_GET, "autoremove")),
                  Step((*FLATPAK, "uninstall", "--unused", "-y", "--noninteractive"), optional=True)],
       refine=lambda a: _plan_removal(a, "autoremove"), timeout=900),
    _a("pkg.add_repo", CONFIRM, lambda a: [Step(("add-apt-repository", "-y", a["ppa"]))],
       {"ppa": Param(v.PPA)}, timeout=300),
    # services
    _a("svc.status", READ,
       lambda a: [Step(("systemctl", "show", f"--property={SVC_PROPERTIES}", "--", a["unit"]))],
       {"unit": Param(v.unit_name)}),
    _a("svc.list_failed", READ,
       lambda a: [Step(("systemctl", "list-units", "--failed", "--no-pager", "--plain"))]),
    *[_a(f"svc.{verb}", _svc_tier(verb), _svc(verb), {"unit": Param(v.unit_name)},
         refine=_canonical_unit)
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
       post=system_mounts_only),
    # Package cache only: a journal vacuum would also delete the owner's user journals.
    _a("disk.clean_caches", CHANGE, lambda a: [Step(("apt-get", "clean"))]),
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
    # self-update: report the latest signed release; installing it needs the owner's click
    _a("sys.update_check", READ, lambda a: [Step((TUXBUTLER_CLI, "update", "--check"))]),
    _a("sys.update", CONFIRM,
       lambda a: [Step(("systemctl", "start", "--no-block", "--", UPDATE_NOW_UNIT))],
       post=_update_started),
    # power
    _a("power.reboot", CONFIRM, lambda a: [Step(("systemctl", "reboot"))]),
    # elevated: the cage limits the run to 600 s; the margin covers unit start and teardown
    _a("sys.elevated", ELEVATED, _elevated,
       {"command": Param(ELEVATED_COMMAND), "reason": Param(ELEVATED_REASON)},
       refine=_refine_elevated, timeout=660),
]}
