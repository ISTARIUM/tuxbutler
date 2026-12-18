"""Butler: owner-side executor for account settings (concept-butler §3, levels U1 to U3).

Runs as the owner inside the owner's own front end (terminal chat, later the desktop app),
never as the agent. The agent only names a typed action; `classify` checks it against fixed
allowlists, the front end asks the owner for anything but reads, and only then `run` acts.
Every change goes into the owner's own log with its old value, so `undo_last` can revert it.

There is no action and no parameter that reaches documents, browser profiles, mail,
keyrings, ~/.ssh, ~/.gnupg or shell history, and no free command: every argv is built here.
"""

from __future__ import annotations

import difflib
import errno
import hashlib
import json
import os
import posixpath
import re
import secrets
import shutil
import signal
import stat
import subprocess
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import configkeys
from .executor import SAFE_PATH, StepResult, scrub

READ, APPROVE, APPROVE_DIFF = "read", "approve", "approve_diff"
TIMEOUT = 30
MAX_VALUE = 1000
MAX_CONFIG = 64 * 1024
MAX_DESKTOP = 256 * 1024
MAX_OUTPUT = 32 * 1024

MEDIA_KEYS = "org.gnome.settings-daemon.plugins.media-keys"
CUSTOM = MEDIA_KEYS + ".custom-keybinding"
CUSTOM_DIR = "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/"
SYSTEM_AUTOSTART = "/etc/xdg/autostart"
MARKER = "X-Tuxbutler"

# --- U1 allowlist ---------------------------------------------------------------------
ALL, ONLY, EXCEPT = "all", "only", "except"
A11Y = "org.gnome.desktop.a11y"
SCHEMAS: dict[str, tuple[str, frozenset]] = {
    "org.gnome.desktop.interface": (ALL, frozenset()),
    "org.gnome.desktop.wm.preferences": (ALL, frozenset()),
    "org.gnome.desktop.wm.keybindings": (ALL, frozenset()),
    "org.gnome.shell.keybindings": (ALL, frozenset()),
    "org.gnome.mutter": (ALL, frozenset()),
    "org.gnome.mutter.keybindings": (ALL, frozenset()),
    "org.gnome.desktop.peripherals.mouse": (ALL, frozenset()),
    "org.gnome.desktop.peripherals.touchpad": (ALL, frozenset()),
    "org.gnome.desktop.peripherals.keyboard": (ALL, frozenset()),
    "org.gnome.desktop.input-sources": (ALL, frozenset()),
    "org.gnome.settings-daemon.plugins.color": (ALL, frozenset()),
    "org.gnome.settings-daemon.plugins.power": (ALL, frozenset()),
    # Custom shortcuts only via user.shortcut_*: their command is a free command line.
    MEDIA_KEYS: (EXCEPT, frozenset({"custom-keybindings"})),
    "org.gnome.desktop.session": (ALL, frozenset()),
    "org.gnome.desktop.screensaver": (ONLY, frozenset({
        "lock-enabled", "lock-delay", "idle-activation-enabled",
        "picture-uri", "picture-uri-dark", "picture-options"})),
    "org.gnome.desktop.background": (ALL, frozenset()),
    "org.gnome.shell.extensions.dash-to-dock": (ALL, frozenset()),
    # Extensions go via user.extension_*, never by writing the lists directly.
    "org.gnome.shell": (ONLY, frozenset({"favorite-apps"})),
    "org.gnome.desktop.sound": (ALL, frozenset()),
    "org.gnome.desktop.notifications": (EXCEPT, frozenset({"application-children"})),
    "org.gnome.nautilus.preferences": (ALL, frozenset()),
    "org.gnome.desktop.calendar": (ALL, frozenset()),
    "org.gnome.desktop.datetime": (ALL, frozenset()),
}
# Wallpapers only from the system set; a URI into the home would name the owner's files.
URI_KEYS = {("org.gnome.desktop.background", "picture-uri"),
            ("org.gnome.desktop.background", "picture-uri-dark"),
            ("org.gnome.desktop.screensaver", "picture-uri"),
            ("org.gnome.desktop.screensaver", "picture-uri-dark")}
BACKGROUNDS = "/usr/share/backgrounds/"
PRIVATE_KEY = re.compile(r"recent|history|search|passw")

# --- U3 allowlist: exact paths below ~/.config ---------------------------------------------
# Files none of whose directives start a program, plus terminals, VS Code, nano and mpv
# whose directives can (shell, key bindings, hints, scripts, includes): for those a change
# may only touch keys on the per-app allowlist in configkeys.FORMATS.
CONFIG_FILES = frozenset({
    "micro/settings.json", "htop/htoprc", "fontconfig/fonts.conf",
    "gtk-3.0/settings.ini", "gtk-4.0/settings.ini",
    *configkeys.FORMATS,
})
# gtk-modules loads shared objects into every GTK app of the owner.
_GTK_MODULES = re.compile(r"^[ \t]*gtk[ \t_-]*modules", re.I | re.M)

_SCHEMA = re.compile(r"[a-z0-9][a-z0-9.-]{0,127}")
_KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_APP = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,200}")
_MIME = re.compile(r"[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}")
_SCHEMES = ("x-scheme-handler/http", "x-scheme-handler/https", "x-scheme-handler/mailto")
# What "default web browser" means: one approval, one undo entry for all three.
BROWSER_TYPES = ("x-scheme-handler/http", "x-scheme-handler/https", "text/html")
_UUID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,100}@[A-Za-z0-9][A-Za-z0-9._+-]{0,100}")
_NAME = re.compile(r"\w[\w .,()+&-]{0,63}")
_BINDING = re.compile(r"(?:<(?:Super|Primary|Control|Ctrl|Alt|Shift|Meta|Hyper)>){0,4}[A-Za-z0-9_]{1,32}")
_URI = re.compile(r"""(['"]?)(file://(/usr/share/backgrounds/[A-Za-z0-9._ +/-]{1,200}))\1""")
_OURS = re.compile(re.escape(CUSTOM_DIR) + r"tuxbutler-(\d{1,4})/")
_PATH = re.compile(re.escape(CUSTOM_DIR) + r"[A-Za-z0-9_-]{1,64}/")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _s(what: str, n: int = 128) -> dict:
    return {"type": "string", "description": what, "maxLength": n}


_SCHEMA_P = _s("gsettings schema, e.g. org.gnome.desktop.interface")
_KEY_P = _s("gsettings key, e.g. color-scheme", 64)
_APP_P = _s("installed desktop id from user_apps_list, e.g. org.gnome.Nautilus.desktop", 200)

# action -> (tier, JSON schema of each parameter). All parameters are required.
ACTIONS: dict[str, tuple[str, dict]] = {
    "user.session_info": (READ, {}),
    "user.setting_list": (READ, {"schema": _SCHEMA_P}),
    "user.setting_get": (READ, {"schema": _SCHEMA_P, "key": _KEY_P}),
    "user.setting_set": (APPROVE, {"schema": _SCHEMA_P, "key": _KEY_P,
                                   "value": _s("value in GVariant text form as gsettings takes it, "
                                               "e.g. 'prefer-dark', true, 1.25, ['a', 'b']",
                                               MAX_VALUE)}),
    "user.setting_reset": (APPROVE, {"schema": _SCHEMA_P, "key": _KEY_P}),
    "user.shortcut_list": (READ, {}),
    "user.shortcut_add": (APPROVE, {"name": _s("shown name of the shortcut", 64),
                                    "binding": _s("key combination, e.g. <Super>t or <Primary><Alt>k", 64),
                                    "app": _APP_P}),
    "user.shortcut_remove": (APPROVE, {"name": _s("name of a shortcut tuxbutler added", 64)}),
    "user.apps_list": (READ, {}),
    "user.default_app_get": (READ, {"mime": _s("MIME type, e.g. application/pdf", 128)}),
    "user.default_app_set": (APPROVE, {"mime": _s("MIME type, e.g. application/pdf or "
                                                  "x-scheme-handler/https", 128), "app": _APP_P}),
    "user.default_browser_set": (APPROVE, {"app": _APP_P}),
    "user.autostart_list": (READ, {}),
    "user.autostart_add": (APPROVE, {"app": _APP_P}),
    "user.autostart_remove": (APPROVE, {"app": _APP_P}),
    "user.extension_list": (READ, {}),
    "user.extension_enable": (APPROVE, {"uuid": _s("extension uuid from user_extension_list", 200)}),
    "user.extension_disable": (APPROVE, {"uuid": _s("extension uuid from user_extension_list", 200)}),
    "user.config_read": (APPROVE, {"app": _s("folder below ~/.config, e.g. gtk-3.0", 64),
                                   "file": _s("file in that folder, e.g. settings.ini", 128)}),
    "user.config_write": (APPROVE_DIFF, {"app": _s("folder below ~/.config, e.g. gtk-3.0", 64),
                                         "file": _s("file in that folder, e.g. settings.ini", 128),
                                         "content": _s("the complete new file content", MAX_CONFIG)}),
    "user.undo": (APPROVE, {}),
}


class Rejected(ValueError):
    """The request is not allowed or not valid. Nothing was asked, nothing ran."""


class Failed(RuntimeError):
    """The owner approved, but the change did not go through."""


@dataclass
class Request:
    action: str
    args: dict
    tier: str
    summary: str
    diff: str = ""
    plan: dict = field(default_factory=dict)


class Runner:
    """argv lists only, never a shell. Clean env apart from what gsettings, xdg-mime and
    gnome-extensions need to reach the owner's session."""

    KEEP = ("HOME", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")

    def env(self) -> dict:
        env = {"PATH": SAFE_PATH, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        env.update({k: v for k, v in os.environ.items() if k in self.KEEP or k.startswith("XDG_")})
        return env

    def run(self, argv: list[str], timeout: int = TIMEOUT) -> StepResult:
        exe = shutil.which(argv[0], path=SAFE_PATH)
        if exe is None:
            return StepResult(None, f"{argv[0]}: not installed")
        proc = subprocess.Popen([exe, *argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=self.env(), cwd="/",
                                start_new_session=True)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            return StepResult(124, f"{argv[0]}: timeout")
        text = out if proc.returncode == 0 else (err or out)
        return StepResult(proc.returncode, text.decode("utf-8", "replace"))


# --- small helpers -----------------------------------------------------------------------
def _gstr(s: str) -> str:
    """A GVariant string literal."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _ungstr(text: str) -> str:
    t = text.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        t = re.sub(r"\\(.)", r"\1", t[1:-1])
    return t


def _parse_strv(text: str) -> list[str]:
    t = text.strip()
    if t.startswith("@as "):
        t = t[4:].strip()
    if t == "[]":
        return []
    items = re.findall(r"'([^'\\]*)'", t)
    if t != "[" + ", ".join(f"'{i}'" for i in items) + "]":
        raise Failed("unexpected shortcut list format")
    return items


def _strv(items: list[str]) -> str:
    return "[" + ", ".join(_gstr(i) for i in items) + "]" if items else "@as []"


def _desktop_fields(text: str) -> dict:
    """Only the few keys the butler needs from a .desktop file's main section."""
    out, section = {}, None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            section = s
            continue
        if section != "[Desktop Entry]" or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        if k in ("Name", "Comment", "NoDisplay", "Hidden", "Type", MARKER) and k not in out:
            out[k] = v.strip()
    return out


def _set_keys(text: str, keys: dict) -> str:
    """Insert `keys` right after [Desktop Entry], replacing earlier values of the same keys."""
    lines, out, section, done = text.splitlines(), [], None, False
    for line in lines:
        s = line.strip()
        if s.startswith("["):
            section = s
            out.append(line)
            if s == "[Desktop Entry]" and not done:
                out += [f"{k}={v}" for k, v in keys.items()]
                done = True
            continue
        if section == "[Desktop Entry]" and "=" in s and s.split("=", 1)[0].strip() in keys:
            continue
        out.append(line)
    if not done:
        raise Rejected("not a valid .desktop file")
    return "\n".join(out) + "\n"


def _read_small(path: str, limit: int = MAX_DESKTOP) -> str | None:
    """Read a system or app-export file (symlinks allowed: Flatpak exports are symlinks)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _cap(text: str) -> str:
    return text if len(text) <= MAX_OUTPUT else text[:MAX_OUTPUT] + "\n[truncated]"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def default_data_dirs(home: str, env=os.environ) -> list[str]:
    dirs = [env.get("XDG_DATA_HOME") or os.path.join(home, ".local/share"),
            *(env.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share").split(":"),
            os.path.join(home, ".local/share/flatpak/exports/share"),
            "/var/lib/flatpak/exports/share", "/var/lib/snapd/desktop"]
    seen, out = set(), []
    for d in dirs:
        d = d.rstrip("/")
        if d.startswith("/") and d not in seen:
            seen.add(d)
            out.append(d)
    return out


class Butler:
    def __init__(self, home: str | None = None, runner=None, data_dirs: list[str] | None = None,
                 system_autostart: str = SYSTEM_AUTOSTART):
        self.home = home or os.path.expanduser("~")
        self.runner = runner or Runner()
        self.data_dirs = data_dirs if data_dirs is not None else default_data_dirs(self.home)
        self.system_autostart = system_autostart
        xdh = os.environ.get("XDG_DATA_HOME", "") if home is None else ""
        self.data_home = (xdh if xdh.startswith("/") else os.path.join(self.home, ".local/share")).rstrip("/")
        # XDG_STATE_HOME only for the real account; an explicit home (tests) stays self-contained.
        xdg = os.environ.get("XDG_STATE_HOME", "") if home is None else ""
        base = xdg if xdg.startswith("/") else os.path.join(self.home, ".local/state")
        self.log_path = os.path.join(base, "tuxbutler", "butler.jsonl")

    # --- front-end API ----------------------------------------------------------------
    def classify(self, action, args) -> Request:
        if not isinstance(action, str) or action not in ACTIONS:
            raise Rejected(f"unknown action: {action}")
        tier, params = ACTIONS[action]
        if not isinstance(args, dict):
            raise Rejected("arguments must be an object")
        extra = set(args) - set(params)
        if extra:
            raise Rejected(f"unknown arguments: {', '.join(sorted(map(str, extra)))}")
        for name in params:
            if not isinstance(args.get(name), str):
                raise Rejected(f"{name}: expected a string")
        try:
            req = getattr(self, "_c_" + action[5:])(dict(args))
        except Failed as e:
            raise Rejected(str(e)) from None
        except OSError as e:
            raise Rejected(e.strerror or str(e)) from None
        req.action, req.tier = action, tier
        return req

    @staticmethod
    def is_change(req: Request) -> bool:
        return req.tier != READ and req.action not in ("user.config_read", "user.undo")

    def run(self, req: Request) -> dict:
        if req.action == "user.undo":
            return self.undo_last()
        name = req.action[5:]
        try:
            result = getattr(self, "_r_" + name)(req)
        except (Rejected, Failed) as e:
            if self.is_change(req):
                self._log({"action": req.action, "args": self._log_args(req), "status": "failed",
                           "summary": req.summary, "error": str(e)})
            return {"status": "rejected" if isinstance(e, Rejected) else "failed", "error": str(e)}
        except OSError as e:
            return {"status": "failed", "error": e.strerror or str(e)}
        if not self.is_change(req):
            return {"status": "ok", "output": _cap(result)}
        output, old = result
        try:
            self._log({"action": req.action, "args": self._log_args(req), "status": "ok",
                       "summary": req.summary, "old": old})
        except OSError as e:
            # The change went through: saying "failed" would invite doing it again.
            note = f"not logged, cannot be undone ({e.strerror or e})"
            return {"status": "ok", "output": f"{output}\n{note}", "note": note}
        return {"status": "ok", "output": output}

    def history(self, n: int = 20) -> list[dict]:
        return self._records()[-n:] if n > 0 else []

    def app_name(self, app: str) -> str:
        """Shown name of an installed app (Rejected if it is not installed)."""
        return self._app(app)["name"]

    def log_problem(self, what: str, error: str) -> None:
        """A front-end problem the owner should find later (`tuxbutler butler-log`), e.g. an
        approval card that could not be shown. Never undoable: no "old" in the record."""
        self._log({"action": "app.problem", "status": "error", "summary": what[:300],
                   "error": error[:500]})

    def last_change(self) -> dict | None:
        """The newest logged change that has not been undone yet."""
        records = self._records()
        undone = {r.get("undoes") for r in records if r.get("action") == "undo" and r.get("status") == "ok"}
        for r in reversed(records):
            if r.get("status") == "ok" and "old" in r and r.get("id") not in undone:
                return r
        return None

    def undo_last(self) -> dict:
        r = self.last_change()
        if r is None:
            return {"status": "rejected", "error": "nothing to undo"}
        try:
            getattr(self, "_u_" + r["action"][5:])(r.get("args") or {}, r["old"])
        except (Rejected, Failed, OSError, KeyError, TypeError) as e:
            msg = str(e) if isinstance(e, (Rejected, Failed)) else f"undo failed: {e}"
            self._log({"action": "undo", "undoes": r.get("id"), "status": "failed",
                       "summary": r.get("summary"), "error": msg})
            return {"status": "failed", "error": msg}
        self._log({"action": "undo", "undoes": r.get("id"), "status": "ok", "summary": r.get("summary")})
        return {"status": "ok", "output": f"undone: {r.get('summary')}"}

    # --- owner log --------------------------------------------------------------------
    def _log_args(self, req: Request) -> dict:
        args = dict(req.args)
        if "content" in args:  # the old content is kept in "old"; the new one is on disk
            args["content"] = f"<{len(args['content'].encode())} bytes>"
        return args

    def _log(self, rec: dict) -> None:
        d = os.path.dirname(self.log_path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        rec = {"id": secrets.token_hex(8),
               "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **rec}
        fd = os.open(self.log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(rec, ensure_ascii=False) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def _records(self) -> list[dict]:
        try:
            fd = os.open(self.log_path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return []
        with open(fd, encoding="utf-8", errors="replace") as f:
            out = []
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict):
                    out.append(r)
            return out

    # --- runner helpers ---------------------------------------------------------------
    def _cmd(self, *argv: str) -> str:
        r = self.runner.run(list(argv), TIMEOUT)
        if r.exit != 0:
            raise Failed((r.output or "").strip()[:500] or f"{argv[0]} failed (exit {r.exit})")
        return r.output

    def _gs_get(self, schema: str, key: str) -> str:
        return self._cmd("gsettings", "get", schema, key).strip()

    def _set_marker(self, old: dict, schema: str, key: str) -> dict:
        """Add what the key reads after tuxbutler's change, so undo can tell later edits.
        If the read-back fails, the record stays as before (undo without the check)."""
        try:
            return {**old, "set": self._gs_get(schema, key)}
        except Failed:
            return old

    def _c_undo(self, a):
        r = self.last_change()
        if r is None:
            raise Rejected("nothing to undo")
        return Request("", a, APPROVE, f"Undo: {r.get('summary')}")

    # --- U0: session -----------------------------------------------------------------
    def _c_session_info(self, a):
        return Request("", a, READ, "read the session type (X11 or Wayland)")

    def _r_session_info(self, req):
        def clean(v):
            return v if re.fullmatch(r"[A-Za-z0-9:_-]{1,64}", v or "") else "unknown"
        return (f"session type: {clean(os.environ.get('XDG_SESSION_TYPE'))}\n"
                f"desktop: {clean(os.environ.get('XDG_CURRENT_DESKTOP'))}")

    # --- U1: gsettings ---------------------------------------------------------------
    def _schema(self, schema: str) -> tuple[str, frozenset]:
        if not _SCHEMA.fullmatch(schema) or ".." in schema:
            raise Rejected("invalid schema name")
        rule = SCHEMAS.get(schema)
        if rule is None and (schema == A11Y or schema.startswith(A11Y + ".")):
            rule = (ALL, frozenset())
        if rule is None:
            raise Rejected(f"schema {schema} is not on the butler's list")
        return rule

    def _allowed(self, schema: str, key: str) -> bool:
        mode, keys = self._schema(schema)
        if PRIVATE_KEY.search(key):
            return False
        return (mode == ALL or (mode == ONLY and key in keys) or (mode == EXCEPT and key not in keys))

    def _key(self, schema: str, key: str) -> None:
        if not _KEY.fullmatch(key):
            raise Rejected("invalid key name")
        if not self._allowed(schema, key):
            raise Rejected(f"{schema} {key} is not on the butler's list")

    def _c_setting_list(self, a):
        self._schema(a["schema"])
        return Request("", a, READ, f"list settings in {a['schema']}")

    def _r_setting_list(self, req):
        schema, lines = req.args["schema"], []
        for line in self._cmd("gsettings", "list-recursively", schema).splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3 and parts[0] == schema and _KEY.fullmatch(parts[1]) \
                    and self._allowed(schema, parts[1]):
                lines.append(f"{parts[1]} {parts[2]}")
        return scrub("\n".join(lines) or "(no settings)")

    def _c_setting_get(self, a):
        self._key(a["schema"], a["key"])
        return Request("", a, READ, f"read {a['schema']} {a['key']}")

    def _r_setting_get(self, req):
        return scrub(self._gs_get(req.args["schema"], req.args["key"]))

    def _value(self, schema: str, key: str, value: str) -> str:
        if not value or len(value) > MAX_VALUE or _CTRL.search(value):
            raise Rejected(f"value must be 1..{MAX_VALUE} characters without control characters")
        if (schema, key) in URI_KEYS:
            m = _URI.fullmatch(value)
            path = m.group(3) if m else ""
            if not m or ".." in path.split("/") or posixpath.normpath(path) != path:
                raise Rejected(f"{key} must be a file:// URI below {BACKGROUNDS}")
            value = _gstr(m.group(2))
        return value

    def _c_setting_set(self, a):
        self._key(a["schema"], a["key"])
        a["value"] = self._value(a["schema"], a["key"], a["value"])
        try:
            now = self._gs_get(a["schema"], a["key"])
        except Failed as e:
            raise Rejected(f"unknown setting: {e}") from None
        return Request("", a, APPROVE,
                       f"Set {a['schema']} {a['key']} to {a['value']} (now {scrub(now)})")

    def _r_setting_set(self, req):
        s, k = req.args["schema"], req.args["key"]
        old = self._gs_get(s, k)
        self._cmd("gsettings", "set", s, k, req.args["value"])
        return f"done: {k} = {req.args['value']}", self._set_marker({"value": old}, s, k)

    def _c_setting_reset(self, a):
        self._key(a["schema"], a["key"])
        try:
            now = self._gs_get(a["schema"], a["key"])
        except Failed as e:
            raise Rejected(f"unknown setting: {e}") from None
        return Request("", a, APPROVE,
                       f"Reset {a['schema']} {a['key']} to its default (now {scrub(now)})")

    def _r_setting_reset(self, req):
        s, k = req.args["schema"], req.args["key"]
        old = self._gs_get(s, k)
        self._cmd("gsettings", "reset", s, k)
        return f"done: {k} reset to default", self._set_marker({"value": old}, s, k)

    def _u_setting_set(self, args, old):
        self._key(args["schema"], args["key"])
        if "set" in old and self._gs_get(args["schema"], args["key"]) != old["set"]:
            raise Failed(f"{args['schema']} {args['key']} was changed after tuxbutler set it; left alone")
        self._cmd("gsettings", "set", args["schema"], args["key"], old["value"])

    _u_setting_reset = _u_setting_set

    # --- U1: custom shortcuts ----------------------------------------------------------
    def _shortcuts(self) -> list[dict]:
        """All custom shortcuts. The command of the owner's own ones is never read: it is a
        free command line and may name their files."""
        out = []
        for path in _parse_strv(self._gs_get(MEDIA_KEYS, "custom-keybindings")):
            if not _PATH.fullmatch(path):
                continue
            rel = f"{CUSTOM}:{path}"
            ours = bool(_OURS.fullmatch(path))
            item = {"path": path, "ours": ours,
                    "name": _ungstr(self._gs_get(rel, "name")),
                    "binding": _ungstr(self._gs_get(rel, "binding"))}
            if ours:
                item["command"] = _ungstr(self._gs_get(rel, "command"))
            out.append(item)
        return out

    def _c_shortcut_list(self, a):
        return Request("", a, READ, "list keyboard shortcuts")

    def _r_shortcut_list(self, req):
        lines = []
        for s in self._shortcuts():
            what = (s["command"].removeprefix("gtk-launch ") + " (added by tuxbutler)"
                    if s["ours"] else "(the owner's own shortcut)")
            lines.append(f"{s['name']} | {s['binding']} | {what}")
        return "\n".join(lines) or "(no custom shortcuts)"

    def _c_shortcut_add(self, a):
        if not _NAME.fullmatch(a["name"]):
            raise Rejected("name: letters, digits, spaces and .,()+&- only, up to 64 characters")
        if not _BINDING.fullmatch(a["binding"]):
            raise Rejected("binding must look like <Super>t or <Primary><Alt>Delete")
        app = self._app(a["app"])
        a["app"] = app["id"]
        try:
            existing = self._shortcuts()
        except Failed as e:
            raise Rejected(f"cannot read the shortcuts: {e}") from None
        if any(s["name"] == a["name"] for s in existing):
            raise Rejected(f"a shortcut named {a['name']} exists already")
        return Request("", a, APPROVE,
                       f"Add keyboard shortcut {a['binding']} that opens {app['name']} ({app['id']})")

    def _r_shortcut_add(self, req):
        a = req.args
        self._app(a["app"])  # still installed
        old = _parse_strv(self._gs_get(MEDIA_KEYS, "custom-keybindings"))
        used = {int(m.group(1)) for p in old if (m := _OURS.fullmatch(p))}
        n = next(i for i in range(len(used) + 1) if i not in used)
        path = f"{CUSTOM_DIR}tuxbutler-{n}/"
        rel = f"{CUSTOM}:{path}"
        # The command is always gtk-launch with a validated desktop id, never free text.
        written = []
        try:
            for k, v in (("name", _gstr(a["name"])), ("command", _gstr(f"gtk-launch {a['app']}")),
                         ("binding", _gstr(a["binding"]))):
                self._cmd("gsettings", "set", rel, k, v)
                written.append(k)
            self._cmd("gsettings", "set", MEDIA_KEYS, "custom-keybindings", _strv(old + [path]))
        except Failed:
            for k in written:  # no half shortcut left behind
                try:
                    self._cmd("gsettings", "reset", rel, k)
                except Failed:
                    pass
            raise
        old_rec = {"list": old, "path": path}
        try:  # what the shortcut reads after the change, so undo can tell later edits
            old_rec["set"] = {k: self._gs_get(rel, k) for k in ("name", "command", "binding")}
        except Failed:
            pass  # no read-back: undo without the check, as before
        return f"done: {a['binding']} opens {a['app']}", old_rec

    def _u_shortcut_add(self, args, old):
        path = old["path"]
        if not _OURS.fullmatch(path):
            raise Failed("not a tuxbutler shortcut")
        if "set" in old:
            rel = f"{CUSTOM}:{path}"
            if any(self._gs_get(rel, k) != v for k, v in old["set"].items()):
                raise Failed(f"the shortcut {args.get('name')} was changed after tuxbutler added it; left alone")
        now = _parse_strv(self._gs_get(MEDIA_KEYS, "custom-keybindings"))
        self._cmd("gsettings", "set", MEDIA_KEYS, "custom-keybindings", _strv([p for p in now if p != path]))
        for k in ("name", "command", "binding"):
            self._cmd("gsettings", "reset", f"{CUSTOM}:{path}", k)

    def _c_shortcut_remove(self, a):
        try:
            existing = self._shortcuts()
        except Failed as e:
            raise Rejected(f"cannot read the shortcuts: {e}") from None
        match = [s for s in existing if s["name"] == a["name"]]
        if not match:
            raise Rejected(f"no shortcut named {a['name']}")
        if not match[0]["ours"]:
            raise Rejected("this shortcut was not made by tuxbutler; the owner can remove it in "
                           "Settings > Keyboard > Custom Shortcuts")
        return Request("", {"name": a["name"]}, APPROVE,
                       f"Remove keyboard shortcut {match[0]['binding']} ({a['name']})",
                       plan={"path": match[0]["path"]})

    def _r_shortcut_remove(self, req):
        path = req.plan["path"]
        rel = f"{CUSTOM}:{path}"
        old_list = _parse_strv(self._gs_get(MEDIA_KEYS, "custom-keybindings"))
        values = {k: self._gs_get(rel, k) for k in ("name", "command", "binding")}
        self._cmd("gsettings", "set", MEDIA_KEYS, "custom-keybindings",
                  _strv([p for p in old_list if p != path]))
        for k in values:
            self._cmd("gsettings", "reset", rel, k)
        return f"done: removed {req.args['name']}", {"list": old_list, "path": path, "values": values}

    def _u_shortcut_remove(self, args, old):
        path = old["path"]
        if not _OURS.fullmatch(path):
            raise Failed("not a tuxbutler shortcut")
        command = _ungstr(old["values"]["command"])
        if not re.fullmatch(r"gtk-launch " + _APP.pattern, command):
            raise Failed("stored shortcut command is not a gtk-launch line")
        rel = f"{CUSTOM}:{path}"
        for k, v in old["values"].items():
            self._cmd("gsettings", "set", rel, k, v)
        now = _parse_strv(self._gs_get(MEDIA_KEYS, "custom-keybindings"))
        if path not in now:
            self._cmd("gsettings", "set", MEDIA_KEYS, "custom-keybindings", _strv(now + [path]))

    # --- U2: apps and default apps -------------------------------------------------------
    def _apps(self) -> dict[str, dict]:
        """Installed desktop ids (XDG rules: the first data dir wins), Hidden ones dropped."""
        found: dict[str, dict] = {}
        for base in self.data_dirs:
            own = base.rstrip("/") == self.data_home
            root = os.path.join(base, "applications")
            for dirpath, _dirs, files in os.walk(root):
                for f in sorted(files):
                    if not f.endswith(".desktop"):
                        continue
                    path = os.path.join(dirpath, f)
                    did = os.path.relpath(path, root).replace("/", "-")
                    if did in found:
                        continue
                    text = _read_small(path)
                    found[did] = {"path": path, "own": own,
                                  **(_desktop_fields(text) if text else {"Hidden": "true"})}
        return {k: v for k, v in found.items()
                if v.get("Hidden") != "true" and v.get("Type", "Application") == "Application"}

    def _app(self, app: str) -> dict:
        if not _APP.fullmatch(app):
            raise Rejected("invalid desktop id")
        did = app if app.endswith(".desktop") else app + ".desktop"
        info = self._apps().get(did)
        if info is None:
            raise Rejected(f"{did} is not an installed app")
        return {"id": did, "path": info["path"], "name": info.get("Name") or did}

    def _c_apps_list(self, a):
        return Request("", a, READ, "list installed apps")

    def _r_apps_list(self, req):
        lines = []
        for did, v in sorted(self._apps().items()):
            if v.get("NoDisplay") == "true":
                continue
            if v["own"]:  # the owner's own launchers: their text may name their files
                lines.append(did)
                continue
            line = f"{did}  {v.get('Name', '')}"
            if v.get("Comment"):
                line += f" - {v['Comment'][:100]}"
            lines.append(line)
        return "\n".join(lines) or "(no apps found)"

    def _mime(self, mime: str) -> str:
        if mime.startswith("x-scheme-handler/"):
            if mime not in _SCHEMES:
                raise Rejected("only http, https and mailto links can get a default app")
        elif not _MIME.fullmatch(mime):
            raise Rejected("invalid MIME type")
        return mime

    def _c_default_app_get(self, a):
        self._mime(a["mime"])
        return Request("", a, READ, f"read the default app for {a['mime']}")

    def _r_default_app_get(self, req):
        return self._cmd("xdg-mime", "query", "default", req.args["mime"]).strip() or "(none set)"

    def _c_default_app_set(self, a):
        self._mime(a["mime"])
        app = self._app(a["app"])
        a["app"] = app["id"]
        return Request("", a, APPROVE, f"Open {a['mime']} with {app['name']} ({app['id']})")

    _MIMEAPPS = ((".config",), "mimeapps.list")

    def _user_default(self, mime: str) -> str | None:
        """The owner's own entry for `mime` in ~/.config/mimeapps.list. The system default
        that xdg-mime query falls back to is not the owner's and is never written back."""
        found = self._read_file(*self._MIMEAPPS, MAX_CONFIG)
        if found is None:
            return None
        section = None
        for line in found[0].splitlines():
            s = line.strip()
            if s.startswith("["):
                section = s
            elif section == "[Default Applications]" and "=" in s and s.split("=", 1)[0].strip() == mime:
                return s.split("=", 1)[1].strip()
        return None

    def _set_user_default(self, mime: str, value: str | None) -> None:
        """Replace (or with None drop) only the first entry for `mime`, nothing else."""
        found = self._read_file(*self._MIMEAPPS, MAX_CONFIG)
        if found is None:
            raise Failed("mimeapps.list is gone; left alone")
        section, out, done = None, [], False
        for line in found[0].splitlines():
            s = line.strip()
            if s.startswith("["):
                section = s
            elif (not done and section == "[Default Applications]" and "=" in s
                  and s.split("=", 1)[0].strip() == mime):
                done = True
                if value is not None:
                    out.append(f"{mime}={value}")
                continue
            out.append(line)
        self._write_file(*self._MIMEAPPS, "\n".join(out) + "\n")

    def _r_default_app_set(self, req):
        mime, app = req.args["mime"], req.args["app"]
        prev = self._user_default(mime)
        self._cmd("xdg-mime", "default", app, mime)
        try:
            now = self._user_default(mime)
        except (Rejected, OSError):
            now = None
        return f"done: {mime} opens with {app}", {"prev": prev, "set": now}

    def _u_default_app_set(self, args, old):
        mime = self._mime(args["mime"])
        if "set" in old:
            if old["set"] is None:
                raise Failed("tuxbutler's entry was not found in mimeapps.list; left alone")
            if self._user_default(mime) != old["set"]:
                raise Failed(f"the default app for {mime} was changed after tuxbutler set it; left alone")
            self._set_user_default(mime, old["prev"])
            return
        # Records from before this check: the old value came from xdg-mime query.
        prev = old.get("app") or ""
        if prev:
            if not _APP.fullmatch(prev):
                raise Failed("stored default app is not a desktop id")
            self._cmd("xdg-mime", "default", prev, mime)
            return
        # No default before: xdg-mime cannot unset, so drop the line it wrote.
        found = self._read_file((".config",), "mimeapps.list", MAX_CONFIG)
        if found is None:
            return
        text, section, out = found[0], None, []
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("["):
                section = s
            elif section == "[Default Applications]" and s.split("=", 1)[0].strip() == mime:
                continue
            out.append(line)
        self._write_file((".config",), "mimeapps.list", "\n".join(out) + "\n")

    def _c_default_browser_set(self, a):
        app = self._app(a["app"])
        a["app"] = app["id"]
        return Request("", a, APPROVE, f"Make {app['name']} ({app['id']}) the default web browser "
                                       "(http and https links, HTML files)")

    def _r_default_browser_set(self, req):
        app, prev = req.args["app"], {}
        for mime in BROWSER_TYPES:
            prev[mime] = self._user_default(mime)
        done = []
        try:
            for mime in BROWSER_TYPES:
                self._cmd("xdg-mime", "default", app, mime)
                done.append(mime)
        except Failed:
            # No half browser switch left behind: put back what was changed so far.
            for mime in done:
                try:
                    self._set_user_default(mime, prev[mime])
                except (Rejected, Failed, OSError):
                    pass
            raise
        types = {}
        for mime in BROWSER_TYPES:
            try:
                now = self._user_default(mime)
            except (Rejected, OSError):
                now = None
            types[mime] = {"prev": prev[mime], "set": now}
        return f"done: {app} is the default web browser", {"types": types}

    def _u_default_browser_set(self, args, old):
        types = old["types"]
        if set(types) != set(BROWSER_TYPES):
            raise Failed("stored browser record is not complete; left alone")
        # All or nothing: if the owner changed any of the three since, touch none.
        for mime in BROWSER_TYPES:
            if types[mime]["set"] is None:
                raise Failed("tuxbutler's entry was not found in mimeapps.list; left alone")
            if self._user_default(mime) != types[mime]["set"]:
                raise Failed(f"the default app for {mime} was changed after tuxbutler set it; "
                             "left alone")
        for mime in BROWSER_TYPES:
            self._set_user_default(mime, types[mime]["prev"])

    # --- U2: autostart -------------------------------------------------------------------
    _AUTOSTART = (".config", "autostart")

    def _autostart_user(self, did: str) -> dict | None:
        found = self._read_file(self._AUTOSTART, did, MAX_DESKTOP)
        if found is None:
            return None
        return {"text": found[0], **_desktop_fields(found[0])}

    def _system_autostart(self, did: str) -> str | None:
        return _read_small(os.path.join(self.system_autostart, did))

    def _c_autostart_list(self, a):
        return Request("", a, READ, "list what starts at login")

    def _r_autostart_list(self, req):
        lines, user = [], {}
        try:
            dfd = self._walk(self._AUTOSTART)
        except FileNotFoundError:
            dfd = None
        if dfd is not None:
            try:
                names = sorted(n for n in os.listdir(dfd) if n.endswith(".desktop"))
            finally:
                os.close(dfd)
            for n in names:
                try:
                    user[n] = self._autostart_user(n)
                except Rejected:
                    continue
        for n, f in user.items():
            if f is None:
                continue
            tag = "added by tuxbutler" if f.get(MARKER) == "true" else "the owner's own entry"
            state = "off" if f.get("Hidden") == "true" else "on"
            lines.append(f"{n}  {f.get('Name', '')}  [{state}, {tag}]")
        try:
            system = sorted(n for n in os.listdir(self.system_autostart) if n.endswith(".desktop"))
        except OSError:
            system = []
        for n in system:
            if n in user:
                continue
            text = self._system_autostart(n)
            f = _desktop_fields(text) if text else {}
            lines.append(f"{n}  {f.get('Name', '')}  [{'off' if f.get('Hidden') == 'true' else 'on'}, system]")
        return "\n".join(lines) or "(nothing starts at login)"

    def _c_autostart_add(self, a):
        app = self._app(a["app"])
        did = a["app"] = app["id"]
        mine = self._autostart_user(did)
        if mine is not None:
            if mine.get(MARKER) == "true" and mine.get("Hidden") == "true":
                return Request("", a, APPROVE, f"Start {app['name']} at login again "
                               f"(remove tuxbutler's switch-off entry)",
                               plan={"mode": "unhide", "old": mine["text"]})
            raise Rejected(f"{did} is in the autostart folder already")
        if self._system_autostart(did) is not None:
            raise Rejected(f"{did} starts at login already (system entry)")
        text = _read_small(app["path"])
        if text is None:
            raise Rejected(f"cannot read {did}")
        return Request("", a, APPROVE, f"Start {app['name']} at login "
                       f"(copy {did} to the autostart folder)",
                       plan={"mode": "create", "content": _set_keys(text, {MARKER: "true"})})

    def _r_autostart_add(self, req):
        did, plan = req.args["app"], req.plan
        mine = self._autostart_user(did)
        if plan["mode"] == "unhide":
            if mine is None or mine["text"] != plan["old"]:
                raise Failed("the autostart entry changed meanwhile; nothing done")
            self._unlink_file(self._AUTOSTART, did)
            return f"done: {did} starts at login again", {"mode": "unhide", "content": plan["old"]}
        if mine is not None:
            raise Failed(f"{did} is in the autostart folder already")
        self._write_file(self._AUTOSTART, did, plan["content"], create_only=True)
        return f"done: {did} starts at login", {"mode": "create", "sha": _sha(plan["content"])}

    def _u_autostart_add(self, args, old):
        did = args["app"]
        if not _APP.fullmatch(did):
            raise Failed("invalid desktop id")
        if old["mode"] == "create":
            mine = self._autostart_user(did)
            if mine is not None:
                if mine.get(MARKER) != "true":
                    raise Failed("the autostart entry is no longer tuxbutler's; left alone")
                if old.get("sha") and _sha(mine["text"]) != old["sha"]:
                    raise Failed("the autostart entry was changed after tuxbutler wrote it; left alone")
                self._unlink_file(self._AUTOSTART, did)
        else:
            if self._autostart_user(did) is not None:
                raise Failed("an autostart entry exists again; left alone")
            self._write_file(self._AUTOSTART, did, old["content"], create_only=True)

    def _c_autostart_remove(self, a):
        if not _APP.fullmatch(a["app"]):
            raise Rejected("invalid desktop id")
        did = a["app"] = a["app"] if a["app"].endswith(".desktop") else a["app"] + ".desktop"
        mine = self._autostart_user(did)
        if mine is not None:
            if mine.get(MARKER) != "true":
                raise Rejected(f"{did} was not added by tuxbutler. The owner can switch it off in "
                               "the Startup Applications or Tweaks app.")
            if mine.get("Hidden") == "true":
                raise Rejected(f"{did} is switched off already")
            return Request("", a, APPROVE, f"Do not start {mine.get('Name') or did} at login "
                           "(delete tuxbutler's autostart entry)",
                           plan={"mode": "delete", "old": mine["text"]})
        system = self._system_autostart(did)
        if system is None:
            raise Rejected(f"{did} does not start at login")
        if _desktop_fields(system).get("Hidden") == "true":
            raise Rejected(f"{did} is switched off already")
        # System entries are switched off for this account only, by the standard override:
        # a copy in ~/.config/autostart with Hidden=true. Undo deletes the copy.
        return Request("", a, APPROVE, f"Do not start {_desktop_fields(system).get('Name') or did} "
                       "at login for this account (system entry, switched off by an override)",
                       plan={"mode": "hide", "content": _set_keys(system, {"Hidden": "true", MARKER: "true"})})

    def _r_autostart_remove(self, req):
        did, plan = req.args["app"], req.plan
        mine = self._autostart_user(did)
        if plan["mode"] == "delete":
            if mine is None or mine["text"] != plan["old"]:
                raise Failed("the autostart entry changed meanwhile; nothing done")
            self._unlink_file(self._AUTOSTART, did)
            return f"done: {did} no longer starts at login", {"mode": "delete", "content": plan["old"]}
        if mine is not None:
            raise Failed("an autostart entry appeared meanwhile; nothing done")
        self._write_file(self._AUTOSTART, did, plan["content"], create_only=True)
        return f"done: {did} no longer starts at login", {"mode": "hide", "sha": _sha(plan["content"])}

    def _u_autostart_remove(self, args, old):
        did = args["app"]
        if not _APP.fullmatch(did):
            raise Failed("invalid desktop id")
        if old["mode"] == "delete":
            if self._autostart_user(did) is not None:
                raise Failed("an autostart entry exists again; left alone")
            self._write_file(self._AUTOSTART, did, old["content"], create_only=True)
        else:
            mine = self._autostart_user(did)
            if mine is not None:
                if mine.get(MARKER) != "true":
                    raise Failed("the autostart entry is no longer tuxbutler's; left alone")
                if old.get("sha") and _sha(mine["text"]) != old["sha"]:
                    raise Failed("the switch-off entry was changed after tuxbutler wrote it; left alone")
                self._unlink_file(self._AUTOSTART, did)

    # --- U2: GNOME extensions -----------------------------------------------------------
    def _extensions(self) -> tuple[set, set]:
        on = set(self._cmd("gnome-extensions", "list", "--enabled").split())
        off = set(self._cmd("gnome-extensions", "list", "--disabled").split())
        return on, off - on

    def _c_extension_list(self, a):
        return Request("", a, READ, "list GNOME extensions")

    def _r_extension_list(self, req):
        on, off = self._extensions()
        return "\n".join([f"{u}  enabled" for u in sorted(on)] +
                         [f"{u}  disabled" for u in sorted(off)]) or "(no extensions)"

    def _c_extension(self, a, verb):
        if not _UUID.fullmatch(a["uuid"]):
            raise Rejected("invalid extension uuid")
        try:
            on, off = self._extensions()
        except Failed as e:
            raise Rejected(f"cannot list extensions: {e}") from None
        if a["uuid"] not in on | off:
            raise Rejected(f"extension {a['uuid']} is not installed")
        return Request("", a, APPROVE, f"{verb.capitalize()} the GNOME extension {a['uuid']}")

    def _c_extension_enable(self, a):
        return self._c_extension(a, "enable")

    def _c_extension_disable(self, a):
        return self._c_extension(a, "disable")

    def _r_extension(self, req, verb):
        uuid = req.args["uuid"]
        on, _ = self._extensions()
        self._cmd("gnome-extensions", verb, uuid)
        old = {"enabled": uuid in on}
        try:
            old["now"] = uuid in self._extensions()[0]
        except Failed:
            pass  # no read-back: undo without the check, as before
        return f"done: {uuid} {verb}d", old

    def _r_extension_enable(self, req):
        return self._r_extension(req, "enable")

    def _r_extension_disable(self, req):
        return self._r_extension(req, "disable")

    def _u_extension_enable(self, args, old):
        if not _UUID.fullmatch(args["uuid"]):
            raise Failed("invalid extension uuid")
        if "now" in old and (args["uuid"] in self._extensions()[0]) != old["now"]:
            raise Failed(f"{args['uuid']} was switched after tuxbutler did it; left alone")
        self._cmd("gnome-extensions", "enable" if old["enabled"] else "disable", args["uuid"])

    _u_extension_disable = _u_extension_enable

    # --- U3: app config files -------------------------------------------------------------
    def _config_path(self, a) -> tuple[tuple, str, str]:
        rel = f"{a['app']}/{a['file']}"
        if rel not in CONFIG_FILES:
            raise Rejected(f"~/.config/{rel} is not on the butler's list of config files")
        parts = rel.split("/")
        return (".config", *parts[:-1]), parts[-1], rel

    def _c_config_read(self, a):
        _, _, rel = self._config_path(a)
        return Request("", a, APPROVE, f"Show ~/.config/{rel} to the agent (it will see the content)")

    def _r_config_read(self, req):
        dirs, name, _ = self._config_path(req.args)
        found = self._read_file(dirs, name, MAX_CONFIG)
        return "(the file does not exist)" if found is None else found[0]

    def _c_config_write(self, a):
        dirs, name, rel = self._config_path(a)
        content = a["content"]
        if len(content.encode()) > MAX_CONFIG:
            raise Rejected(f"content is larger than {MAX_CONFIG // 1024} KiB")
        # Control and format characters (ESC, C1, bidi overrides) could hide lines in the diff.
        if any(c not in "\n\t" and unicodedata.category(c) in ("Cc", "Cf") for c in content):
            raise Rejected("content must be text without control or format characters")
        if rel.startswith("gtk-") and _GTK_MODULES.search(content):
            raise Rejected("gtk-modules loads code into every GTK app; not allowed")
        found = self._read_file(dirs, name, MAX_CONFIG)
        old = None if found is None else found[0]
        if old == content:
            raise Rejected("the file has this content already")
        try:  # terminals, VS Code, nano, mpv: only allowlisted keys may change
            configkeys.check(rel, old, content)
        except configkeys.Refused as e:
            raise Rejected(str(e)) from None
        diff = "".join(difflib.unified_diff(
            (old or "").splitlines(keepends=True), content.splitlines(keepends=True),
            fromfile=f"~/.config/{rel}" if old is not None else "/dev/null",
            tofile=f"~/.config/{rel}"))
        verb = "Change" if old is not None else "Create"
        return Request("", a, APPROVE_DIFF, f"{verb} ~/.config/{rel}", diff=diff, plan={"old": old})

    def _r_config_write(self, req):
        dirs, name, rel = self._config_path(req.args)
        found = self._read_file(dirs, name, MAX_CONFIG)
        if (None if found is None else found[0]) != req.plan["old"]:
            raise Failed(f"~/.config/{rel} changed since the approval; nothing written")
        content = req.args["content"]
        self._write_file(dirs, name, content, create_only=found is None)
        return f"done: ~/.config/{rel} written", {"content": req.plan["old"], "sha": _sha(content)}

    def _u_config_write(self, args, old):
        dirs, name, rel = self._config_path(args)
        found = self._read_file(dirs, name, MAX_CONFIG)
        if found is None or _sha(found[0]) != old["sha"]:
            raise Failed(f"~/.config/{rel} was changed after tuxbutler wrote it; left alone")
        if old["content"] is None:
            self._unlink_file(dirs, name)
        else:
            self._write_file(dirs, name, old["content"])

    # --- files below the home: no symlinks anywhere, regular files only -----------------
    def _walk(self, dirs: tuple, create: bool = False) -> int:
        """fd of home/dirs[0]/dirs[1]/..., each step opened with O_NOFOLLOW."""
        fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for d in dirs:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                try:
                    nfd = os.open(d, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(d, 0o700, dir_fd=fd)
                    nfd = os.open(d, flags, dir_fd=fd)
                except OSError as e:
                    if e.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise Rejected(f"{d} is a symlink or not a folder; tuxbutler leaves it alone") from None
                    raise
                os.close(fd)
                fd = nfd
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _read_file(self, dirs: tuple, name: str, limit: int) -> tuple[str, int] | None:
        """(text, mode), or None if the file (or a folder on the way) does not exist."""
        try:
            dfd = self._walk(dirs)
        except FileNotFoundError:
            return None
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            except FileNotFoundError:
                return None
            except OSError as e:
                if e.errno == errno.ELOOP:
                    raise Rejected(f"{name} is a symlink; tuxbutler leaves it alone") from None
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise Rejected(f"{name} is not a regular file")
                if st.st_size > limit:
                    raise Rejected(f"{name} is larger than {limit // 1024} KiB")
                data = os.read(fd, limit + 1)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
        if len(data) > limit:
            raise Rejected(f"{name} is larger than {limit // 1024} KiB")
        try:
            return data.decode("utf-8"), stat.S_IMODE(st.st_mode)
        except UnicodeDecodeError:
            raise Rejected(f"{name} is not UTF-8 text") from None

    def _write_file(self, dirs: tuple, name: str, text: str, create_only: bool = False) -> None:
        """Atomic: temp file + rename in the same folder; keeps the mode, 0600 for new files."""
        dfd = self._walk(dirs, create=True)
        tmp = f".{name}.tuxbutler-{secrets.token_hex(4)}"
        try:
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                mode = 0o600
            else:
                if not stat.S_ISREG(st.st_mode):
                    raise Rejected(f"{name} is a symlink or not a regular file; tuxbutler leaves it alone")
                if create_only:
                    raise Failed(f"{name} exists already")
                mode = stat.S_IMODE(st.st_mode)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dfd)
            try:
                os.fchmod(fd, mode)
                data = text.encode()
                while data:
                    data = data[os.write(fd, data):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
            raise
        finally:
            os.close(dfd)

    def _unlink_file(self, dirs: tuple, name: str) -> None:
        dfd = self._walk(dirs)
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                raise Rejected(f"{name} is a symlink or not a regular file; tuxbutler leaves it alone")
            os.unlink(name, dir_fd=dfd)
        finally:
            os.close(dfd)
