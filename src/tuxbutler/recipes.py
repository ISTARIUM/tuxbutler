"""Recipes ("Rezepte"): shipped, structured setups the owner starts (docs/rezepte.md).

A recipe is a TOML file in the package directory `rezepte/`, so it ships inside the signed
release and is root-owned once installed. Nothing else ever becomes a recipe: not a pasted
text, not a file of the agent or the owner. A recipe names steps of a closed set of types;
every value passes a validator here, on every plan and every run, whatever the file says.

The broker plans a recipe (which steps are done, open or skipped, every root-side effect
spelled out), the owner approves exactly that plan once with the password, and the broker
runs the open steps in order. Every step has a deterministic done-check, so running a
recipe again resumes where it stopped. No model is involved; the owner picks the options.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
import tomllib
from dataclasses import dataclass, field

from . import actions
from . import validate as v
from .actions import CHANGE, Text
from .executor import ExecResult, execute, scrub
from .validate import ValidationError

RECIPE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rezepte")
# Root-only broker state (StateDirectory), not the agent's home /var/lib/tuxbutler: the
# agent must not be able to claim a file as "written by an earlier run".
STATE_DIR = "/var/lib/tuxbutler-broker/rezepte"
NAME = re.compile(r"[a-z0-9-]{1,40}")
MAX_RECIPE = 64 * 1024
MAX_CONTENT = 16 * 1024
MAX_KEY = 64 * 1024
MAX_STEPS = 60
MAX_OUTPUT = 4000  # per step, sent to the owner's terminal and kept in the result
SECURE_BOOT_VAR = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
MODULE_SETTLE = 5.0  # seconds udev may take to create the device node after modprobe

# Kernel modules a recipe may load. Anything else is refused, whatever the recipe says.
MODULES = frozenset({"v4l2loopback"})

# Where a `datei` step may write: directory -> allowed file names. Plain names only.
_CONF = r"[a-z0-9][a-z0-9_.-]{0,60}\.conf"
FILE_TARGETS: dict[str, re.Pattern] = {
    "/etc/modprobe.d": re.compile(_CONF),
    "/etc/modules-load.d": re.compile(_CONF),
    "/usr/local/bin": re.compile(r"[a-z0-9][a-z0-9_-]{0,40}"),
    "/usr/local/share/applications": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.desktop"),
}
# A command in /usr/local/bin or a menu entry in /usr/local/share/applications must not
# shadow one the system or Flatpak already has (PATH and XDG order put /usr/local first).
SHADOWED: dict[str, tuple[str, ...]] = {
    "/usr/local/bin": ("/usr/bin", "/usr/sbin", "/bin", "/sbin"),
    "/usr/local/share/applications": ("/usr/share/applications",
                                      "/var/lib/flatpak/exports/share/applications"),
}
KEYRING_DIRS = ("/usr/share/keyrings", "/etc/apt/keyrings")
KEYRING_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,60}\.gpg")
SOURCES_DIR = "/etc/apt/sources.list.d"
SOURCES_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,60}\.sources")
PREFS_DIR = "/etc/apt/preferences.d"
# Older one-line forms of a source that the vendor's own package replaces by the deb822
# file (its postinst deletes the .list when it matches): .sources path -> (.list path, line).
# Such a .list counts as the vendor's own and is removed by the step, as the package would.
LEGACY_LISTS: dict[str, tuple[str, re.Pattern]] = {
    "/etc/apt/sources.list.d/microsoft-edge.sources": (
        "/etc/apt/sources.list.d/microsoft-edge.list",
        re.compile(r"deb (\[arch=[^]]*\bamd64\b[^]]*\][ \t]*) "
                   r"https?://packages\.microsoft\.com/repos/edge stable main")),
}
# deb822 fields a recipe source has (Architectures optional), in the order written.
DEB822_FIELDS = ("Types", "URIs", "Suites", "Components", "Architectures", "Signed-By")
_DEB822_LINE = re.compile(r"(?P<key>[A-Za-z][A-Za-z0-9-]*):[ \t]*(?P<val>.*)")
_DEB822_TOKEN = {"types": re.compile(r"deb"),
                 "uris": re.compile(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~/-]*)?"),
                 "suites": re.compile(r"[a-z0-9._/-]{1,60}"),
                 "components": re.compile(r"[a-z0-9._-]{1,60}"),
                 "architectures": re.compile(r"[a-z0-9]{1,20}"),
                 "signed-by": re.compile(r"/[A-Za-z0-9_./-]+")}
_PIN_PACKAGES = v.Pattern("vorrang (package name or prefix with *)",
                          r"[a-z0-9][a-z0-9.+-]{0,60}\*?")
# Directories a step may create if they are missing (their parent must exist).
CREATABLE_DIRS = frozenset({"/usr/local/share/applications", "/etc/apt/keyrings"})
MODES = {"0644": 0o644, "0755": 0o755}

INFO, ROOT, OWNER = "info", "root", "owner"
DONE, OPEN, SKIPPED, BLOCKED = "done", "open", "skipped", "blocked"
STOP, CONTINUE = "stopp", "weiter"

_ID = v.Pattern("step id", r"[a-z0-9][a-z0-9-]{0,39}")
_OPTION = v.Pattern("option name", r"[a-z][a-z0-9_]{0,29}")
_VALUE = v.Pattern("option value", r"[a-z0-9][a-z0-9-]{0,29}")
_TITLE = Text("title", 120, multiline=False)
_LONG = Text("text", 4000, multiline=True)
_CONTENT = Text("file content", MAX_CONTENT, multiline=True)
_KEY_URL = v.Pattern("key URL", r"https://[A-Za-z0-9.-]+(?::443)?/[A-Za-z0-9._~/-]{1,200}", 260)
_FINGERPRINT = v.Pattern("fingerprint (40 hex digits, upper case)", r"[0-9A-F]{40}")
_CHECK_PATH = v.Pattern("device path", r"/dev/[a-z0-9]{1,30}")
_DESKTOP_ID = v.Pattern("desktop id", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,200}\.desktop", 210)
_REPO_FILE_URL = v.Pattern("flatpakrepo URL",
                           r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._~/-]{0,200}\.flatpakrepo", 260)
_REPO_URL = v.Pattern("repository URL", r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._~/-]{0,200}", 260)
# The one Flatpak remote a recipe may add. A second remote would be a second app store.
FLATHUB = "flathub"
FLATPAK_PKG = "flatpak"
FLATPAK_REPO_CONFIG = "/var/lib/flatpak/repo/config"
# modprobe output when the kernel refuses an unsigned or untrusted module (Secure Boot).
_SIGNATURE_ERROR = re.compile(r"Key was rejected by service|Required key not available", re.I)


class RecipeError(ValueError):
    """The recipe, an option or a step value is not allowed. Nothing runs."""


class FileRefused(RecipeError):
    """A target path is unsafe (symlink, foreign owner, writable by others)."""


# --- loading ------------------------------------------------------------------------------

@dataclass
class Recipe:
    name: str
    sha256: str
    title: str
    description: str
    options: dict[str, dict]
    steps: list[dict] = field(default_factory=list)


def _keys(raw: dict, required: set, optional: set, where: str) -> None:
    unknown = sorted(set(raw) - required - optional)
    if unknown:
        raise RecipeError(f"{where}: unknown key(s): {', '.join(unknown)}")
    missing = sorted(required - set(raw))
    if missing:
        raise RecipeError(f"{where}: missing key(s): {', '.join(missing)}")


def _check(check, value, where: str):
    try:
        return check(value)
    except ValidationError as e:
        raise RecipeError(f"{where}: {e}") from None


def _str_list(value, check, where: str) -> list[str]:
    if not isinstance(value, list) or len(value) > 30:
        raise RecipeError(f"{where}: expected a list (at most 30 entries)")
    return [_check(check, x, where) for x in value]


def check_file_target(path) -> tuple[str, str]:
    """Allowlisted directory and plain file name, or RecipeError."""
    if not isinstance(path, str) or "\x00" in path:
        raise RecipeError("file path: expected a string")
    d, name = os.path.split(path)
    rx = FILE_TARGETS.get(d)
    if rx is None or not rx.fullmatch(name) or ".." in name:
        raise RecipeError(f"file path not allowed: {path[:200]}")
    return d, name


def _plain(path, dirs, rx, what: str) -> str:
    if not isinstance(path, str):
        raise RecipeError(f"{what}: expected a string")
    d, name = os.path.split(path)
    if d not in dirs or not rx.fullmatch(name) or ".." in name:
        raise RecipeError(f"{what} not allowed: {path[:200]}")
    return path


def _content(value, where: str) -> str:
    text = _check(_CONTENT, value, where)
    if actions.elevated_refused(text):
        raise RecipeError(f"{where}: content names a protected tool or tuxbutler itself")
    return text


def _v_pruefen(s, where):
    _keys(s, set(), {"pakete", "flatpaks"}, where)
    return {"pakete": _str_list(s.get("pakete", []), v.APT_PACKAGE, where),
            "flatpaks": _str_list(s.get("flatpaks", []), v.FLATPAK_APP, where)}


def _on_error(s, where) -> str:
    return _check(v.OneOf("bei_fehler", (STOP, CONTINUE)), s.get("bei_fehler", STOP), where)


def _v_paket(s, where):
    _keys(s, {"quelle", "name"}, {"bei_fehler"}, where)
    source = _check(v.OneOf("quelle", ("apt", "flatpak")), s["quelle"], where)
    check = v.APT_PACKAGE if source == "apt" else v.FLATPAK_APP
    return {"quelle": source, "name": _check(check, s["name"], where),
            "bei_fehler": _on_error(s, where)}


def deb822_fields(text: str) -> dict[str, tuple[str, ...]] | None:
    """The fields of a one-stanza deb822 sources file that decide what apt does, normalised
    (lower-case keys, sorted tokens, URIs without trailing slash). Comments, X-Repolib-Name
    and a repeated identical Architectures line are ignored. None if the file holds anything
    else (another field such as Enabled or Trusted, a second stanza, an unreadable line)."""
    stanzas, cur, last = [], {}, None
    for line in text.split("\n"):
        if line.startswith("#"):
            continue
        if not line.strip():
            if cur:
                stanzas.append(cur)
            cur, last = {}, None
            continue
        if line[0] in " \t":  # folded continuation of the previous field
            if last is None:
                return None
            cur[last][-1] += " " + line.strip()
            continue
        m = _DEB822_LINE.fullmatch(line.rstrip())
        if m is None:
            return None
        last = m["key"].lower()
        cur.setdefault(last, []).append(m["val"].strip())
    if cur:
        stanzas.append(cur)
    if len(stanzas) != 1:
        return None
    out = {}
    for key, vals in stanzas[0].items():
        if key == "x-repolib-name":
            continue
        if key not in _DEB822_TOKEN:
            return None
        if len(vals) > 1 and not (key == "architectures" and len(set(vals)) == 1):
            return None
        tokens = vals[0].split()
        if key == "uris":
            tokens = [t.rstrip("/") for t in tokens]
        out[key] = tuple(sorted(tokens))
    return out


def _deb822_source(text: str, keyring: str, where: str) -> dict[str, tuple[str, ...]]:
    """A recipe's own sources content: exactly the fields of DEB822_FIELDS, one line each,
    https only, one URI, Types deb, Signed-By the step's keyring."""
    keys = []
    for line in text.split("\n")[:-1]:
        m = _DEB822_LINE.fullmatch(line)
        if m is None or m["key"] not in DEB822_FIELDS:
            raise RecipeError(f"{where}: sources content must be deb822 lines "
                              f"'Field: value' with fields {', '.join(DEB822_FIELDS)}")
        keys.append(m["key"])
    required = set(DEB822_FIELDS) - {"Architectures"}
    if not text.endswith("\n") or len(keys) != len(set(keys)) or not required <= set(keys):
        raise RecipeError(f"{where}: sources content needs {', '.join(sorted(required))} once "
                          "each and ends in a newline")
    fields = deb822_fields(text)
    if fields is None:
        raise RecipeError(f"{where}: sources content is not valid deb822")
    for key, tokens in fields.items():
        if not tokens or any(not _DEB822_TOKEN[key].fullmatch(t) for t in tokens):
            raise RecipeError(f"{where}: sources field {key}: value not allowed")
    if len(fields["uris"]) != 1:
        raise RecipeError(f"{where}: sources content must name exactly one https URI")
    if fields["signed-by"] != (keyring,):
        raise RecipeError(f"{where}: Signed-By must name the step's keyring {keyring}")
    return fields


def pref_content(origin: str, packages: str) -> str:
    """apt preferences for a third-party source: nothing from it wins by default (priority
    1), only the named packages install and update from it (500, like any other source)."""
    return (f"Package: *\nPin: origin {origin}\nPin-Priority: 1\n\n"
            f"Package: {packages}\nPin: origin {origin}\nPin-Priority: 500\n")


def pref_path(sources_file: str) -> str:
    stem = os.path.basename(sources_file).rsplit(".", 1)[0]
    return f"{PREFS_DIR}/tuxbutler-{stem}.pref"


def _v_apt_quelle(s, where):
    _keys(s, {"schluessel_url", "fingerabdruck", "schluesselbund", "quelldatei", "inhalt",
              "vorrang"}, set(), where)
    keyring = _plain(s["schluesselbund"], KEYRING_DIRS, KEYRING_NAME, f"{where}: keyring")
    sources = _plain(s["quelldatei"], (SOURCES_DIR,), SOURCES_NAME, f"{where}: sources file")
    content = _content(s["inhalt"], where)
    fields = _deb822_source(content, keyring, where)
    origin = fields["uris"][0].split("/")[2]
    packages = _check(_PIN_PACKAGES, s["vorrang"], where)
    return {"schluessel_url": _check(_KEY_URL, s["schluessel_url"], where),
            "fingerabdruck": _check(_FINGERPRINT, s["fingerabdruck"], where),
            "schluesselbund": keyring, "quelldatei": sources, "inhalt": content,
            "vorrang": packages, "praeferenz": pref_path(sources),
            "praeferenz_inhalt": pref_content(origin, packages)}


def _v_flatpak_quelle(s, where):
    _keys(s, {"datei_url", "repo_url", "fingerabdruck"}, set(), where)
    return {"datei_url": _check(_REPO_FILE_URL, s["datei_url"], where),
            "repo_url": _check(_REPO_URL, s["repo_url"], where),
            "fingerabdruck": _check(_FINGERPRINT, s["fingerabdruck"], where)}


_OPTIONS_LINE = re.compile(r"options[ \t]+(?P<name>\S+)(?:[ \t]+.*)?")


def _module_config(d: str, text: str, where: str) -> None:
    """modprobe.d: only `options <allowed module> ...` (no install/remove/softdep/blacklist,
    which run commands or change other drivers). modules-load.d: only allowed module names.
    No backslash: both parsers join continued lines, which would hide a second directive."""
    if "\\" in text:
        raise RecipeError(f"{where}: no backslash in {d} files")
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or (d == "/etc/modules-load.d" and line.startswith(";")):
            continue
        if d == "/etc/modprobe.d":
            m = _OPTIONS_LINE.fullmatch(line)
            if m is None or m["name"] not in MODULES:
                raise RecipeError(f"{where}: {d} files may only hold 'options <module> ...' "
                                  f"for {', '.join(sorted(MODULES))}: {line[:60]}")
        elif line not in MODULES:
            raise RecipeError(f"{where}: {d} files may only name {', '.join(sorted(MODULES))}: "
                              f"{line[:60]}")


def _v_datei(s, where):
    _keys(s, {"pfad", "modus", "inhalt"}, set(), where)
    d, _name = check_file_target(s["pfad"])
    if not isinstance(s["modus"], str) or s["modus"] not in MODES:
        raise RecipeError(f"{where}: modus must be one of: {', '.join(MODES)}")
    content = _content(s["inhalt"], where)
    if d in ("/etc/modprobe.d", "/etc/modules-load.d"):
        _module_config(d, content, where)
    return {"pfad": s["pfad"], "modus": s["modus"], "inhalt": content}


def _v_modul(s, where):
    _keys(s, {"name"}, {"pfad_da", "mensch", "bei_fehler"}, where)
    if not isinstance(s["name"], str) or s["name"] not in MODULES:
        raise RecipeError(f"{where}: module not allowed: {str(s['name'])[:60]}")
    return {"name": s["name"],
            "pfad_da": _check(_CHECK_PATH, s["pfad_da"], where) if "pfad_da" in s else None,
            "mensch": _check(_LONG, s["mensch"], where) if "mensch" in s else None,
            "bei_fehler": _on_error(s, where)}


# Owner-account actions a `nutzer` step may name -> the butler action it runs.
OWNER_ACTIONS = {"autostart": "user.autostart_add"}


def _v_nutzer(s, where):
    _keys(s, {"aktion", "app"}, set(), where)
    return {"aktion": _check(v.OneOf("aktion", tuple(OWNER_ACTIONS)), s["aktion"], where),
            "app": _check(_DESKTOP_ID, s["app"], where)}


def _v_hinweis(s, where):
    _keys(s, {"text"}, {"nur_wenn_neu"}, where)
    out = {"text": _check(_LONG, s["text"], where)}
    if "nur_wenn_neu" in s:  # ids checked in parse(): earlier package steps only
        out["nur_wenn_neu"] = _str_list(s["nur_wenn_neu"], _ID, where)
        if not out["nur_wenn_neu"]:
            raise RecipeError(f"{where}: nur_wenn_neu must name at least one step")
    return out


# type -> (validator of the type's own keys, side). The closed set of step types.
STEP_TYPES = {
    "pruefen": (_v_pruefen, INFO),
    "paket": (_v_paket, ROOT),
    "apt_quelle": (_v_apt_quelle, ROOT),
    "flatpak_quelle": (_v_flatpak_quelle, ROOT),
    "datei": (_v_datei, ROOT),
    "modul": (_v_modul, ROOT),
    "nutzer": (_v_nutzer, OWNER),
    "hinweis": (_v_hinweis, INFO),
}


def _option(name: str, raw) -> dict:
    where = f"option {name}"
    if not isinstance(raw, dict):
        raise RecipeError(f"{where}: expected a table")
    _keys(raw, {"frage", "werte", "standard"}, set(), where)
    values = _str_list(raw["werte"], _VALUE, where)
    if not values or len(set(values)) != len(values):
        raise RecipeError(f"{where}: werte must be a non-empty list without duplicates")
    if raw["standard"] not in values:
        raise RecipeError(f"{where}: standard must be one of werte")
    return {"frage": _check(_TITLE, raw["frage"], where), "werte": values,
            "standard": raw["standard"]}


def _when(raw, options: dict, where: str) -> dict:
    if not isinstance(raw, dict) or not raw:
        raise RecipeError(f"{where}: wenn must be a table of option = value")
    out = {}
    for k, val in raw.items():
        if k not in options:
            raise RecipeError(f"{where}: wenn names an unknown option: {str(k)[:40]}")
        vals = val if isinstance(val, list) else [val]
        if not vals or any(x not in options[k]["werte"] for x in vals):
            raise RecipeError(f"{where}: wenn {k} names a value the option does not offer")
        out[k] = list(vals)
    return out


def parse(name: str, data: bytes) -> Recipe:
    """Validate a recipe file completely. Any doubt is a RecipeError."""
    try:
        raw = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise RecipeError(f"recipe {name}: not valid TOML ({e})") from None
    _keys(raw, {"titel", "schritt"}, {"beschreibung", "optionen"}, f"recipe {name}")
    opts_raw = raw.get("optionen", {})
    if not isinstance(opts_raw, dict):
        raise RecipeError("optionen must be a table")
    options = {_check(_OPTION, k, "option"): _option(k, val) for k, val in opts_raw.items()}
    steps_raw = raw["schritt"]
    if not isinstance(steps_raw, list) or not 1 <= len(steps_raw) <= MAX_STEPS:
        raise RecipeError(f"schritt must be a list of 1..{MAX_STEPS} steps")
    steps, ids, owner_seen = [], set(), False
    for i, s in enumerate(steps_raw, 1):
        where = f"step {i}"
        if not isinstance(s, dict):
            raise RecipeError(f"{where}: expected a table")
        typ = s.get("typ")
        if not isinstance(typ, str) or typ not in STEP_TYPES:
            raise RecipeError(f"{where}: unknown step type: {str(typ)[:40]}")
        sid = _check(_ID, s.get("id"), where)
        where = f"step {sid}"
        if sid in ids:
            raise RecipeError(f"{where}: duplicate id")
        ids.add(sid)
        own = {k: val for k, val in s.items() if k not in ("id", "typ", "titel", "wenn")}
        validator, side = STEP_TYPES[typ]
        # Owner steps run after the root part; a recipe that says otherwise would mislead.
        if side == OWNER:
            owner_seen = True
        elif side == ROOT and owner_seen:
            raise RecipeError(f"{where}: root steps must come before owner steps")
        # flatpak itself comes from apt, installed by the recipe as an ordinary step first.
        if typ == "flatpak_quelle" and not any(
                x["typ"] == "paket" and x["quelle"] == "apt" and x["name"] == FLATPAK_PKG
                for x in steps):
            raise RecipeError(f"{where}: needs an earlier paket step installing apt package "
                              f"{FLATPAK_PKG}")
        step = {"id": sid, "typ": typ, "side": side,
                "titel": _check(_TITLE, s.get("titel"), where),
                "wenn": _when(s["wenn"], options, where) if "wenn" in s else {},
                **validator(own, where)}
        # A hint shown only after a fresh install names earlier package steps.
        for ref in step.get("nur_wenn_neu", ()):
            if not any(x["id"] == ref and x["typ"] == "paket" for x in steps):
                raise RecipeError(f"{where}: nur_wenn_neu names no earlier paket step: {ref}")
        steps.append(step)
    return Recipe(name, hashlib.sha256(data).hexdigest(),
                  _check(_TITLE, raw["titel"], "titel"),
                  _check(_LONG, raw["beschreibung"], "beschreibung") if "beschreibung" in raw else "",
                  options, steps)


# Owner a recipe file and its directory must have when root reads them (tests patch it).
RECIPE_OWNER = 0


def _trusted(st: os.stat_result, what: str) -> None:
    """Run as root, a recipe is only read from root's own files: a file or directory another
    user owns or may write could be swapped for a recipe nobody shipped."""
    if st.st_uid != RECIPE_OWNER or st.st_mode & 0o022:
        raise RecipeError(f"{what} is not owned by root alone (owner or group/others may write)")


def load(name, directory: str = RECIPE_DIR) -> Recipe:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise RecipeError("Rezeptname: 1 bis 40 Zeichen a-z, 0-9, -")
    as_root = os.geteuid() == 0
    try:
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as e:
        raise RecipeError(f"recipe directory not readable: {e.strerror}") from None
    try:
        if as_root:
            _trusted(os.fstat(dfd), "recipe directory")
        try:
            fd = os.open(name + ".toml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=dfd)
        except FileNotFoundError:
            raise RecipeError(f"kein Rezept namens {name}") from None
        except OSError as e:
            raise RecipeError(f"recipe {name} not readable: {e.strerror}") from None
    finally:
        os.close(dfd)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise RecipeError(f"recipe {name} is not a regular file")
        if as_root:
            _trusted(st, f"recipe {name}")
        data = f.read(MAX_RECIPE + 1)
    if len(data) > MAX_RECIPE:
        raise RecipeError(f"recipe {name} is larger than {MAX_RECIPE} bytes")
    return parse(name, data)


def available(directory: str = RECIPE_DIR) -> list[tuple[str, str]]:
    """(name, title) of every shipped recipe; a broken one shows its error as title."""
    try:
        files = sorted(f[:-5] for f in os.listdir(directory) if f.endswith(".toml"))
    except OSError:
        return []
    out = []
    for n in files:
        if not NAME.fullmatch(n):
            continue
        try:
            out.append((n, load(n, directory).title))
        except RecipeError as e:
            out.append((n, f"(fehlerhaft: {e})"))
    return out


def resolve_options(recipe: Recipe, given) -> dict[str, str]:
    """Owner's choices over the recipe's defaults. Only listed values, never a guess.
    The owner reads these errors at `tuxbutler rezept --option`: German, like the plan."""
    given = {} if given is None else given
    if not isinstance(given, dict):
        raise RecipeError("Optionen müssen als name=wert angegeben werden")
    unknown = sorted(str(k)[:40] for k in given if k not in recipe.options)
    if unknown:
        known = ", ".join(recipe.options) or "keine"
        raise RecipeError(f"unbekannte Option{'en' if len(unknown) > 1 else ''}: "
                          f"{', '.join(unknown)} (dieses Rezept kennt: {known})")
    out = {}
    for k, o in recipe.options.items():
        val = given.get(k, o["standard"])
        if val not in o["werte"]:
            raise RecipeError(f"Option {k}: {str(val)[:40]} ist nicht möglich; "
                              f"möglich: {', '.join(o['werte'])}")
        out[k] = val
    return out


def applies(step: dict, options: dict) -> bool:
    return all(options.get(k) in vals for k, vals in step["wenn"].items())


# --- host access --------------------------------------------------------------------------

def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(data: bytes) -> bytes:
    """ASCII-armored OpenPGP public key -> binary (checksum checked); binary passes as is."""
    if data[:1] and data[0] & 0x80:
        return data
    text = data.decode("ascii", "replace").replace("\r\n", "\n")
    begin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
    if text.count(begin) != 1:
        raise RecipeError("key: expected exactly one armored public key block")
    body = text.split(begin, 1)[1].split("-----END PGP PUBLIC KEY BLOCK-----", 1)[0]
    lines = body.strip("\n").split("\n")
    # Armor headers (e.g. "Version:") end at the first blank line.
    if "" in lines and any(":" in l for l in lines[:lines.index("")]):
        lines = lines[lines.index("") + 1:]
    crc = None
    if lines and lines[-1].startswith("="):
        crc = lines.pop()[1:]
    try:
        raw = base64.b64decode("".join(l.strip() for l in lines), validate=True)
    except (ValueError, binascii.Error):
        raise RecipeError("key: armor is not valid base64") from None
    if crc is not None:
        try:
            want = base64.b64decode(crc.strip(), validate=True)
        except (ValueError, binascii.Error):
            raise RecipeError("key: armor checksum is not valid base64") from None
        if want != _crc24(raw).to_bytes(3, "big"):
            raise RecipeError("key: armor checksum mismatch")
    return raw


# Packets of a public keyring: signature, public key, user id, public subkey, user attribute
# (trust packets are local to a gpg keyring and never travel). Anything else is refused.
_KEYRING_PACKETS = frozenset({2, 6, 13, 14, 17})


def pgp_primary_fingerprints(data: bytes) -> list[str]:
    """V4 fingerprints of the primary public keys in a binary OpenPGP keyring, read here
    without gpg (RFC 4880: SHA-1 over 0x99, two-byte length, key packet body). Anything
    this reader does not fully understand (other key versions, partial lengths, secret keys, cut-off
    data) is refused rather than skipped."""
    out, i, n = [], 0, len(data)
    while i < n:
        h = data[i]
        i += 1
        if not h & 0x80:
            raise RecipeError("key: not an OpenPGP packet")
        if h & 0x40:  # new packet format
            tag = h & 0x3F
            if i >= n:
                raise RecipeError("key: cut off")
            o = data[i]
            i += 1
            if o < 192:
                length = o
            elif o < 224:
                if i >= n:
                    raise RecipeError("key: cut off")
                length = ((o - 192) << 8) + data[i] + 192
                i += 1
            elif o == 255:
                length = int.from_bytes(data[i:i + 4], "big")
                i += 4
            else:
                raise RecipeError("key: partial packet lengths are not supported")
        else:  # old packet format
            tag, ltype = (h >> 2) & 0x0F, h & 0x03
            if ltype == 3:
                raise RecipeError("key: indeterminate packet length")
            size = (1, 2, 4)[ltype]
            length = int.from_bytes(data[i:i + size], "big")
            i += size
        body = data[i:i + length]
        if len(body) != length:
            raise RecipeError("key: cut off")
        i += length
        if tag in (5, 7):
            raise RecipeError("key: contains secret key material")
        if tag not in _KEYRING_PACKETS:
            raise RecipeError(f"key: unexpected packet type {tag}")
        if tag in (6, 14) and (not body or body[0] != 4):
            raise RecipeError("key: only version 4 keys are supported")
        if tag == 6:
            if length > 0xFFFF:
                raise RecipeError("key: key packet too large")
            fp = hashlib.sha1(b"\x99" + length.to_bytes(2, "big") + body).hexdigest().upper()
            out.append(fp)
    return out


def verified_key(data: bytes, fingerprint: str) -> bytes:
    """Binary OpenPGP keyring from `data` (armored or binary), only if it holds exactly one
    primary key and that key has `fingerprint`. The bytes returned are the bytes checked;
    they are what gets written as keyring, no gpg involved."""
    key = dearmor(data)
    fprs = pgp_primary_fingerprints(key)
    if fprs != [fingerprint]:
        shown = ", ".join(fprs) or "none"
        raise RecipeError(f"key fingerprint mismatch: expected {fingerprint}, got {shown}")
    return key


def parse_flatpakrepo(data: bytes) -> dict[str, str]:
    """Keys of the [Flatpak Repo] group of a .flatpakrepo file."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise RecipeError("flatpakrepo: not UTF-8") from None
    group, out = None, {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            group = line
            continue
        if group == "[Flatpak Repo]" and "=" in line:
            k, val = line.split("=", 1)
            out[k.strip()] = val.strip()
    if group is None:
        raise RecipeError("flatpakrepo: no [Flatpak Repo] group")
    return out


@dataclass
class Existing:
    data: bytes
    mode: int
    uid: int


class Host:
    """Everything a recipe reads or writes on the machine. `root` lets tests run in a
    temporary tree; `uid`/`gid` are the owner every directory on the way must have."""

    def __init__(self, root: str = "/", state_dir: str = STATE_DIR, uid: int = 0, gid: int = 0,
                 settle: float = MODULE_SETTLE):
        self.root, self.state_dir, self.uid, self.gid, self.settle = root, state_dir, uid, gid, settle

    def path(self, p: str) -> str:
        return os.path.join(self.root, p.lstrip("/"))

    # --- read-only facts ---
    def os_release(self) -> str:
        try:
            with open(self.path("/etc/os-release"), encoding="utf-8", errors="replace") as f:
                text = f.read(16384)
        except OSError:
            return "unbekannt"
        for line in text.splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')[:100]
        return "unbekannt"

    def secure_boot(self) -> bool | None:
        """True/False from the EFI variable's last byte; None without EFI (legacy boot).
        Read directly: mokutil stays on the never list."""
        try:
            with open(self.path(SECURE_BOOT_VAR), "rb") as f:
                data = f.read(64)
        except OSError:
            return None
        return bool(data) and data[-1] == 1

    def gpus(self) -> list[str]:
        out = actions.system_query(["lspci"])
        return [l.split(": ", 1)[1][:120] for l in out.splitlines()
                if ": " in l and any(k in l for k in ("VGA compatible", "3D controller",
                                                      "Display controller"))]

    def apt_installed(self, name: str) -> bool:
        return actions.apt_installed(name)

    def flatpak_installed(self, app: str) -> bool:
        out = actions.system_query(["flatpak", "list", "--system", "--app", "--columns=application"])
        return app in out.split()

    def flatpak_remotes(self) -> dict[str, str]:
        """System-wide Flatpak remotes: name -> URL. Empty if flatpak is not installed."""
        out = actions.system_query(["flatpak", "remotes", "--system", "--columns=name,url"])
        remotes = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                remotes[parts[0]] = parts[1]
        return remotes

    def flathub_ready(self) -> bool:
        return FLATHUB in self.flatpak_remotes()

    def flatpak_remote_config(self, remote: str) -> dict[str, str] | None:
        """Keys of `[remote "<remote>"]` in the system repo config; None if the file or the
        group is missing (or the file is unsafe to read)."""
        try:
            cur = self.read(FLATPAK_REPO_CONFIG)
        except FileRefused:
            return None
        if cur is None:
            return None
        group, out, found = None, {}, False
        for line in cur.data.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                group = line
                found = found or group == f'[remote "{remote}"]'
                continue
            if group == f'[remote "{remote}"]' and "=" in line:
                k, val = line.split("=", 1)
                out[k.strip()] = val.strip()
        return out if found else None

    def module_loaded(self, name: str) -> bool:
        return os.path.isdir(self.path(f"/sys/module/{name}"))

    def exists(self, p: str) -> bool:
        return os.path.exists(self.path(p))

    def lexists(self, p: str) -> bool:
        """Also true for a dangling symlink: a name that is taken is taken."""
        return os.path.lexists(self.path(p))

    def wait_for(self, check, seconds: float | None = None) -> bool:
        end = time.monotonic() + (self.settle if seconds is None else seconds)
        while True:
            if check():
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.2)

    # --- files, never through a symlink ---
    def _open_dir(self, d: str, create: bool = False) -> int:
        """fd of directory `d`, walked component by component without following links.
        Every directory on the way must be a real directory of root, writable by no one
        else. Only an allowlisted last directory may be created."""
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        parts = [p for p in d.split("/") if p]
        try:
            for i, part in enumerate(parts):
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                try:
                    nfd = os.open(part, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not (create and i == len(parts) - 1 and d in CREATABLE_DIRS):
                        raise
                    os.mkdir(part, 0o700, dir_fd=fd)
                    nfd = os.open(part, flags, dir_fd=fd)
                    os.fchown(nfd, self.uid, self.gid)
                    os.fchmod(nfd, 0o755)
                except OSError:
                    raise FileRefused(f"{d}: not a real directory (symlink?)") from None
                st = os.fstat(nfd)
                os.close(fd)
                fd = nfd
                if (st.st_uid != self.uid or st.st_mode & 0o002
                        or (st.st_mode & 0o020 and st.st_gid != self.gid)):
                    raise FileRefused(f"{d}: directory not owned by root alone")
            return fd
        except BaseException:
            os.close(fd)
            raise

    def read(self, p: str, cap: int = MAX_KEY) -> Existing | None:
        d, name = os.path.split(p)
        try:
            dfd = self._open_dir(d)
        except FileNotFoundError:
            return None
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=dfd)
            except FileNotFoundError:
                return None
            except OSError:
                raise FileRefused(f"{p}: is a symlink or not readable; left alone") from None
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise FileRefused(f"{p}: not a regular file; left alone")
                data = f.read(cap + 1)
            if len(data) > cap:
                raise FileRefused(f"{p}: larger than expected; left alone")
            return Existing(data, stat.S_IMODE(st.st_mode), st.st_uid)
        finally:
            os.close(dfd)

    def write(self, p: str, data: bytes, mode: int) -> None:
        """Atomic: temp file in the same directory, fsync, rename, fsync the directory."""
        d, name = os.path.split(p)
        dfd = self._open_dir(d, create=True)
        tmp = f".tuxbutler-{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dfd)
            try:
                os.fchown(fd, self.uid, self.gid)
                os.fchmod(fd, mode)
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp = None
            os.fsync(dfd)
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
            os.close(dfd)

    def remove(self, p: str) -> None:
        """Unlink a regular file through the checked directory fd; a missing file is fine."""
        d, name = os.path.split(p)
        dfd = self._open_dir(d)
        try:
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if not stat.S_ISREG(st.st_mode):
                raise FileRefused(f"{p}: not a regular file; left alone")
            os.unlink(name, dir_fd=dfd)
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def backup(self, recipe: str, run_id: str, p: str, cur: Existing) -> str:
        """Previous content of `p` before a run replaces or removes it, kept root-only under
        <state_dir>/backup/<recipe>/<run id>/<path>. Returns where it went."""
        dest = os.path.join(self.state_dir, "backup", recipe, run_id, p.lstrip("/"))
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        d = self.state_dir
        # makedirs applies its mode to the last level only: every level root-only.
        for part in os.path.relpath(os.path.dirname(dest), self.state_dir).split("/"):
            d = os.path.join(d, part)
            try:
                os.mkdir(d, 0o700)
            except FileExistsError:
                pass
            os.chmod(d, 0o700)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(cur.data)
            f.flush()
            os.fsync(f.fileno())
        return dest

    # --- what earlier runs wrote (sha256 per path) ---
    def _state_path(self, name: str) -> str:
        return os.path.join(self.state_dir, name + ".json")

    def state(self, name: str) -> dict:
        try:
            fd = os.open(self._state_path(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return {}
        with os.fdopen(fd, "rb") as f:
            try:
                st = json.loads(f.read(MAX_RECIPE))
            except ValueError:
                return {}
        files = st.get("files") if isinstance(st, dict) else None
        return {k: val for k, val in files.items() if isinstance(k, str) and isinstance(val, str)} \
            if isinstance(files, dict) else {}

    def remember(self, name: str, path: str, data: bytes) -> None:
        files = self.state(name)
        files[path] = hashlib.sha256(data).hexdigest()
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        tmp = self._state_path(name) + f".{secrets.token_hex(4)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps({"files": files}, sort_keys=True).encode())
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, self._state_path(name))

    # --- keys ---
    def download(self, url: str) -> bytes:
        from .updater import UpdateError, fetch
        try:
            return fetch(url, MAX_KEY)
        except UpdateError as e:
            raise RecipeError(f"key download: {e}") from None


# --- planning -----------------------------------------------------------------------------

def _foreign(host: Host, recipe: Recipe, path: str, cur: Existing, want: bytes) -> bool:
    """True if `path` holds something else that no earlier run of this recipe wrote."""
    if cur.data == want:
        return False
    return host.state(recipe.name).get(path) != hashlib.sha256(cur.data).hexdigest()


def _state_paket(s, host, recipe, ctx):
    eff = {"source": s["quelle"], "name": s["name"],
           "from": "Flathub" if s["quelle"] == "flatpak" else "apt-Quellen"}
    installed = (host.apt_installed if s["quelle"] == "apt" else host.flatpak_installed)(s["name"])
    if installed:
        return DONE, eff, None
    if s["quelle"] == "flatpak" and not host.flathub_ready():
        if ctx.get("flatpak_ahead"):
            return OPEN, eff, "kommt von Flathub, das dieses Rezept einrichtet; wird beim Lauf geprüft"
        return BLOCKED, eff, "Flathub ist auf diesem Rechner nicht eingerichtet"
    # A run reads the package lists first (and again after a new source), so a name the
    # current lists do not know yet is open; the run checks it again and stops if need be.
    if s["quelle"] == "apt" and not actions.apt_available(s["name"]):
        if ctx["source_ahead"]:
            return OPEN, eff, "kommt aus der neuen Paketquelle; wird beim Lauf geprüft"
        return OPEN, eff, "Paketlisten werden beim Lauf aktualisiert"
    try:
        clean, tier = _pkg_check(s)
    except ValidationError as e:
        return BLOCKED, eff, f"Paket nicht installierbar: {e}"
    if tier != CHANGE:
        return BLOCKED, eff, "Paket nicht installierbar"
    return OPEN, eff, None


def _pkg_check(s) -> tuple[dict, str]:
    """The agent's own pkg.install validation (exact names, apt knows the package)."""
    action = actions.ACTIONS["pkg.install"]
    clean = action.validate({"name": s["name"], "source": s["quelle"]})
    return clean, action.tier_for(clean)


def _ours(host: Host, recipe: Recipe, path: str, cur: Existing) -> bool:
    return host.state(recipe.name).get(path) == hashlib.sha256(cur.data).hexdigest()


def _legacy_list_is_vendors(rx: re.Pattern, data: bytes) -> bool:
    """Every line that is not blank or a comment is the vendor's own old source line."""
    lines = [l.strip() for l in data.decode("utf-8", "replace").splitlines()]
    lines = [l for l in lines if l and not l.startswith("#")]
    return bool(lines) and all(rx.fullmatch(l) for l in lines)


@dataclass
class SourceState:
    """What an apt_quelle step finds: which of its files are already right, what is in the
    way. `todo` lists the writes and removals a run does, in order."""
    blocked: str | None = None
    ring_ok: bool = False
    todo: list[tuple[str, str]] = field(default_factory=list)  # (write|remove, path)


def _source_state(s, host: Host, recipe: Recipe) -> SourceState:
    st = SourceState()
    legacy = LEGACY_LISTS.get(s["quelldatei"])
    try:
        ring, src, pref = (host.read(s["schluesselbund"]), host.read(s["quelldatei"], MAX_CONTENT),
                           host.read(s["praeferenz"], MAX_CONTENT))
        old = host.read(legacy[0], MAX_CONTENT) if legacy else None
    except FileRefused as e:
        st.blocked = str(e)
        return st
    if ring is not None:
        try:
            st.ring_ok = s["fingerabdruck"] in pgp_primary_fingerprints(ring.data)
        except RecipeError:
            st.ring_ok = False
        if not st.ring_ok and not _ours(host, recipe, s["schluesselbund"], ring):
            st.blocked = f"{s['schluesselbund']} enthält einen anderen Schlüssel"
            return st
    if not st.ring_ok:
        st.todo.append(("write", s["schluesselbund"]))
    want = deb822_fields(s["inhalt"])
    if src is None or (deb822_fields(src.data.decode("utf-8", "replace")) != want):
        if src is not None and not _ours(host, recipe, s["quelldatei"], src):
            st.blocked = f"{s['quelldatei']} existiert mit anderem Inhalt"
            return st
        st.todo.append(("write", s["quelldatei"]))
    if old is not None:
        if not (_legacy_list_is_vendors(legacy[1], old.data) or _ours(host, recipe, legacy[0], old)):
            st.blocked = f"{legacy[0]} existiert mit anderem Inhalt"
            return st
        st.todo.append(("remove", legacy[0]))
    if pref is None or pref.data != s["praeferenz_inhalt"].encode():
        if pref is not None and not _ours(host, recipe, s["praeferenz"], pref):
            st.blocked = f"{s['praeferenz']} existiert mit anderem Inhalt"
            return st
        st.todo.append(("write", s["praeferenz"]))
    return st


def _state_apt_quelle(s, host, recipe, ctx):
    ctx["source_ahead"] = True
    eff = {"key_url": s["schluessel_url"], "fingerprint": s["fingerabdruck"],
           "keyring": s["schluesselbund"], "sources_file": s["quelldatei"], "content": s["inhalt"],
           "pref_file": s["praeferenz"], "pref_content": s["praeferenz_inhalt"]}
    st = _source_state(s, host, recipe)
    if st.blocked:
        return BLOCKED, eff, st.blocked
    removes = [p for op, p in st.todo if op == "remove"]
    if removes:
        eff["removes"] = removes
    if not st.todo:
        return DONE, eff, None
    return OPEN, eff, None


def _same_url(a: str | None, b: str) -> bool:
    return a is not None and a.rstrip("/") == b.rstrip("/")


def _state_flatpak_quelle(s, host, recipe, ctx):
    ctx["flatpak_ahead"] = True
    eff = {"remote": FLATHUB, "repo_file_url": s["datei_url"], "repo_url": s["repo_url"],
           "fingerprint": s["fingerabdruck"]}
    have = host.flatpak_remotes().get(FLATHUB)
    if have is None:
        return OPEN, eff, None
    if not _same_url(have, s["repo_url"]):
        return BLOCKED, eff, (f"{FLATHUB} ist schon eingerichtet, aber mit anderer Adresse "
                              f"({have[:100]})")
    # Same URL is not enough: a remote with signature checks switched off would install
    # whatever the network serves.
    conf = host.flatpak_remote_config(FLATHUB)
    if conf is None:
        return BLOCKED, eff, (f"{FLATHUB} ist eingerichtet, aber seine Einstellungen in "
                              f"{FLATPAK_REPO_CONFIG} sind nicht lesbar")
    if conf.get("gpg-verify", "true").lower() in ("false", "0"):
        return BLOCKED, eff, (f"{FLATHUB} ist eingerichtet, aber ohne Signaturprüfung "
                              "(gpg-verify=false); das richtet TuxButler nicht um")
    return DONE, eff, None


def _state_datei(s, host, recipe, ctx):
    eff = {"path": s["pfad"], "mode": s["modus"], "content": s["inhalt"]}
    want = s["inhalt"].encode()
    d, name = os.path.split(s["pfad"])
    for other in SHADOWED.get(d, ()):
        if host.lexists(f"{other}/{name}"):
            return BLOCKED, eff, (f"{other}/{name} gibt es schon; {s['pfad']} würde es "
                                  "verdecken")
    try:
        cur = host.read(s["pfad"], MAX_CONTENT)
    except FileRefused as e:
        return BLOCKED, eff, str(e)
    if cur is None:
        return OPEN, eff, None
    if _foreign(host, recipe, s["pfad"], cur, want):
        return BLOCKED, eff, (f"{s['pfad']} existiert schon mit anderem Inhalt; "
                              "TuxButler überschreibt keine fremden Dateien")
    if cur.data == want and cur.mode == MODES[s["modus"]] and cur.uid == host.uid:
        return DONE, eff, None
    return OPEN, eff, None


def _state_modul(s, host, recipe, ctx):
    eff = {"module": s["name"], "check_path": s["pfad_da"]}
    done = host.module_loaded(s["name"]) and (s["pfad_da"] is None or host.exists(s["pfad_da"]))
    return (DONE if done else OPEN), eff, None


# Done-checks of every root step type. A type without one cannot be planned.
DONE_CHECKS = {"paket": _state_paket, "apt_quelle": _state_apt_quelle,
               "flatpak_quelle": _state_flatpak_quelle, "datei": _state_datei,
               "modul": _state_modul}


def inventory(s: dict, host: Host) -> dict:
    lines, warnings = [f"System: {host.os_release()}"], []
    gpus = host.gpus()
    lines.append("Grafik: " + ("; ".join(gpus) if gpus else "nicht erkannt"))
    if any("nvidia" in g.lower() for g in gpus):
        warnings.append("NVIDIA-Grafik: OBS und die virtuelle Kamera brauchen evtl. den "
                        "proprietären Treiber.")
    sb = host.secure_boot()
    lines.append("Secure Boot: " + {True: "an", False: "aus", None: "kein EFI"}[sb])
    if sb:
        warnings.append("Secure Boot ist an: selbst gebaute Kernel-Module (DKMS) brauchen eine "
                        "MOK-Signatur, die du selbst bestätigst.")
    have = [p for p in s["pakete"] if host.apt_installed(p)]
    have += [p for p in s["flatpaks"] if host.flatpak_installed(p)]
    missing = [p for p in s["pakete"] + s["flatpaks"] if p not in have]
    if have:
        lines.append("Installiert: " + ", ".join(have))
    if missing:
        lines.append("Fehlt: " + ", ".join(missing))
    return {"lines": lines, "warnings": warnings}


def _hash(recipe: Recipe, options: dict, steps: list[dict]) -> str:
    core = {"name": recipe.name, "recipe_sha": recipe.sha256, "options": options,
            "steps": [{k: s.get(k) for k in ("id", "typ", "side", "state", "effect", "note")}
                      for s in steps]}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def plan(recipe: Recipe, given_options, host: Host) -> dict:
    """What a run would do now. Changes nothing (the inventory only reads)."""
    options = resolve_options(recipe, given_options)
    ctx = {"source_ahead": False}
    steps, inv, hints = [], None, []
    for s in recipe.steps:
        e = {"id": s["id"], "typ": s["typ"], "titel": s["titel"], "side": s["side"]}
        if not applies(s, options):
            e["state"] = SKIPPED
        elif s["typ"] == "pruefen":
            e["state"] = INFO
            inv = inventory(s, host)
        elif s["typ"] == "hinweis":
            e["state"] = INFO
            e["text"] = s["text"]
            if s.get("nur_wenn_neu"):
                e["nur_wenn_neu"] = list(s["nur_wenn_neu"])
            hints.append(s["text"])
        elif s["typ"] == "nutzer":
            e["state"] = OWNER
            e["effect"] = {"action": s["aktion"], "app": s["app"]}
        else:
            e["state"], e["effect"], note = DONE_CHECKS[s["typ"]](s, host, recipe, ctx)
            if note:
                e["note"] = note
        steps.append(e)
    return {"name": recipe.name, "title": recipe.title, "description": recipe.description,
            "recipe_sha": recipe.sha256,
            "options": {k: {"value": options[k], **o} for k, o in recipe.options.items()},
            "inventory": inv, "hints": hints, "steps": steps,
            "blocked": any(e["state"] == BLOCKED for e in steps),
            "needs_password": any(e["side"] == ROOT and e["state"] == OPEN for e in steps),
            "plan_hash": _hash(recipe, options, steps)}


# --- running ------------------------------------------------------------------------------

@dataclass
class Outcome:
    ok: bool
    output: str
    handoff: str | None = None  # text for the owner (what only a human can do)
    backups: list[str] = field(default_factory=list)  # where replaced files were saved


def _cap(text: str) -> str:
    text = scrub(text).strip()
    return text if len(text) <= MAX_OUTPUT else "[...]\n" + text[-MAX_OUTPUT:]


def _run_paket(s, host, runner, recipe, ctx) -> Outcome:
    try:
        clean, tier = _pkg_check(s)
    except ValidationError:
        if not (s["quelle"] == "apt" and ctx["source_ahead"] and not ctx["updated"]):
            raise
        # The package comes from a source added by this recipe: read its lists once.
        runner.run(("apt-get", "update", "-q"), 600)
        ctx["updated"] = True
        clean, tier = _pkg_check(s)
    if tier != CHANGE:
        raise RecipeError(f"{s['name']}: not installable in this tier")
    res: ExecResult = execute(actions.ACTIONS["pkg.install"], clean, tier, runner)
    installed = (host.apt_installed if s["quelle"] == "apt" else host.flatpak_installed)(s["name"])
    return Outcome(res.exit == 0 and installed, _cap(res.output))


def _save(host: Host, recipe: Recipe, ctx: dict, path: str, cur: Existing | None) -> None:
    """Keep what is about to be replaced or removed (listed in the run result and audit)."""
    if cur is not None:
        ctx["backups"].append(host.backup(recipe.name, ctx["run_id"], path, cur))


def _run_apt_quelle(s, host, runner, recipe, ctx) -> Outcome:
    st = _source_state(s, host, recipe)
    if st.blocked:
        raise RecipeError(st.blocked)
    data = {s["quelldatei"]: s["inhalt"].encode(),
            s["praeferenz"]: s["praeferenz_inhalt"].encode()}
    if not st.ring_ok:
        data[s["schluesselbund"]] = verified_key(host.download(s["schluessel_url"]),
                                                 s["fingerabdruck"])
    done, log = [], []  # (path, previous content or None), in the order they changed
    for op, path in st.todo:
        cur = host.read(path, MAX_KEY)
        _save(host, recipe, ctx, path, cur)
        if op == "remove":
            host.remove(path)
            log.append(f"{path} removed (old form of the same source)")
        else:
            host.write(path, data[path], 0o644)
            host.remember(recipe.name, path, data[path])
            log.append(f"key {s['fingerabdruck']} -> {path}" if path == s["schluesselbund"]
                       else f"{path} written")
        done.append((path, cur))
    r = runner.run(("apt-get", "update", "-q"), 600)
    ctx["updated"] = r.exit == 0
    out = "\n".join(log) + f"\n$ apt-get update -q\n{r.output}"
    if r.exit != 0:
        # apt cannot read the new source: put every file back as it was, so the machine's
        # package lists keep working, then report.
        for path, cur in reversed(done):
            if cur is None:
                host.remove(path)
            else:
                host.write(path, cur.data, cur.mode)
            out += f"\n{path} restored"
    return Outcome(r.exit == 0, _cap(out))


def _run_flatpak_quelle(s, host, runner, recipe, ctx) -> Outcome:
    state, _eff, note = _state_flatpak_quelle(s, host, recipe, ctx)
    if state == BLOCKED:
        raise RecipeError(note)
    repo = parse_flatpakrepo(host.download(s["datei_url"]))
    if not _same_url(repo.get("Url"), s["repo_url"]):
        raise RecipeError(f"flatpakrepo: Url is {str(repo.get('Url'))[:100]}, expected {s['repo_url']}")
    try:
        key = base64.b64decode(repo.get("GPGKey", ""), validate=True)
    except ValueError:
        raise RecipeError("flatpakrepo: GPGKey is not valid base64") from None
    if not key:
        raise RecipeError(f"key fingerprint mismatch: expected {s['fingerabdruck']}, got none")
    key = verified_key(key, s["fingerabdruck"])
    # flatpak gets a file of our own making: only the checked URL and the checked key, no
    # other keys from the download (filters, extra remotes, icons) reach it.
    text = (f"[Flatpak Repo]\nTitle=Flathub\nUrl={s['repo_url']}\n"
            f"GPGKey={base64.b64encode(key).decode()}\n")
    with tempfile.TemporaryDirectory(prefix="tuxbutler-flatpakrepo-") as d:
        path = os.path.join(d, "flathub.flatpakrepo")
        with open(path, "w", encoding="ascii") as f:
            f.write(text)
        argv = ("flatpak", "remote-add", "--system", "--if-not-exists", FLATHUB, path)
        r = runner.run(argv, 300)
    ok = r.exit == 0 and _same_url(host.flatpak_remotes().get(FLATHUB), s["repo_url"])
    return Outcome(ok, _cap(f"key {s['fingerabdruck']} checked\n$ {' '.join(argv[:5])} "
                            f"<checked file>\n{r.output}"))


def _run_datei(s, host, runner, recipe, ctx) -> Outcome:
    state, _eff, note = _state_datei(s, host, recipe, ctx)
    if state == BLOCKED:
        raise RecipeError(note)
    data = s["inhalt"].encode()
    _save(host, recipe, ctx, s["pfad"], host.read(s["pfad"], MAX_CONTENT))
    host.write(s["pfad"], data, MODES[s["modus"]])
    host.remember(recipe.name, s["pfad"], data)
    return Outcome(True, f"{s['pfad']} written ({s['modus']})")


def _run_modul(s, host, runner, recipe, ctx) -> Outcome:
    name = s["name"]
    if not isinstance(name, str) or name not in MODULES:
        raise RecipeError(f"module not allowed: {str(name)[:60]}")
    loaded_before = host.module_loaded(name)
    r = runner.run(("modprobe", "--", name), 120)
    out = f"$ modprobe -- {name}\n{r.output}"
    ok = r.exit == 0 and host.wait_for(
        lambda: host.module_loaded(name) and (s["pfad_da"] is None or host.exists(s["pfad_da"])))
    handoff = None
    if not ok and s["pfad_da"] and r.exit == 0:
        out += f"\n{s['pfad_da']} is missing"
        if loaded_before:
            # modprobe does nothing for a loaded module: it still has its old settings.
            handoff = (f"Das Modul {name} war schon geladen, aber mit anderen Einstellungen, "
                       f"deshalb fehlt {s['pfad_da']}. Starte den Rechner neu; danach lädt es "
                       "mit den neuen Einstellungen.")
    elif not ok and _SIGNATURE_ERROR.search(r.output or ""):
        handoff = s["mensch"]
    return Outcome(ok, _cap(out), handoff)


RUNNERS = {"paket": _run_paket, "apt_quelle": _run_apt_quelle,
           "flatpak_quelle": _run_flatpak_quelle, "datei": _run_datei, "modul": _run_modul}


def new_context(run_id: str | None = None) -> dict:
    return {"source_ahead": False, "flatpak_ahead": False, "updated": False,
            "run_id": run_id or secrets.token_hex(6), "backups": []}


def needs_refresh(recipe: Recipe, plan: dict) -> bool:
    """True if the run installs an apt package: then it reads the package lists first."""
    steps = {s["id"]: s for s in recipe.steps}
    return any(e["state"] == OPEN and steps[e["id"]]["typ"] == "paket"
               and steps[e["id"]]["quelle"] == "apt" for e in plan["steps"])


def refresh_lists(runner, ctx: dict) -> Outcome:
    """`apt-get update` once at the start of a run, so the plan's 'open' packages that the
    old lists did not know are checked against current ones."""
    r = runner.run(("apt-get", "update", "-q"), 600)
    ctx["updated"] = r.exit == 0
    return Outcome(r.exit == 0, _cap(f"$ apt-get update -q\n{r.output}"))


def run_step(step: dict, host: Host, runner, recipe: Recipe, ctx: dict) -> Outcome:
    """One open root step. RecipeError/ValidationError mean: deviation, stop the run.
    Backups this step made are in ctx["backups"] (also when it raises)."""
    ctx["backups"] = []
    try:
        out = RUNNERS[step["typ"]](step, host, runner, recipe, ctx)
    except ValidationError as e:
        raise RecipeError(str(e)) from None
    out.backups = list(ctx["backups"])
    return out


def audit_args(step: dict) -> dict:
    """What the audit log keeps of a step: everything but file contents (their sha256)."""
    out = {"step": step["id"], "typ": step["typ"]}
    for k, val in step.items():
        if k in ("id", "typ", "side", "titel", "wenn", "mensch", "text"):
            continue
        if k in ("inhalt", "praeferenz_inhalt"):
            out[f"{k}_sha256"] = hashlib.sha256(val.encode()).hexdigest()
        else:
            out[k] = val
    return out
