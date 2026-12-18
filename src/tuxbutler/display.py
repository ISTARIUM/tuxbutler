"""Text shown to the owner, independent of the front end (terminal or desktop app).

No GUI imports here: the app's pure helpers live here so they are testable without gi.
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from html import escape
from typing import NamedTuple
from urllib.parse import urlsplit, urlunsplit

_FENCE = re.compile(r"^\s*```.*$\n?", re.M)
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+", re.M)
_STRONG = re.compile(r"(\*\*|__)(?=\S)(.+?)(?<=\S)\1")
_EM = re.compile(r"(?<![\w*])\*(?=\S)([^*\n]+?)(?<=\S)\*(?![\w*])")
_CODE = re.compile(r"`([^`\n]+)`")
# http(s) only; stops at whitespace and at characters that cannot end a URL in prose.
_URL = re.compile(r"https?://[^\s<>\"'`]+[^\s<>\"'`.,;:!?)\]}]")
# C0 except tab and newline, DEL, C1 (ESC and CSI included).
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def strip_controls(text: str) -> str:
    """Control characters out of text the agent wrote (answers, tool lines, diffs), so it
    cannot move the cursor, clear lines or redraw an approval prompt. Newline and tab stay."""
    return _CONTROL.sub("", text)


_MARKS = {"\t": "⇥", "\r": "␍", "\v": "␋", "\f": "␌"}
# Letters that draw nothing (Hangul fillers, braille blank) are not whitespace to Unicode.
_BLANK_LETTERS = {"ᅟ", "ᅠ", "ㅤ", "ﾠ", "⠀"}


def _hidden(c: str) -> bool:
    if c in _MARKS or c in _BLANK_LETTERS:
        return True
    cat = unicodedata.category(c)
    # Cc control, Cf format (zero-width, bidi), Zl/Zp line breaks, Zs spaces other than " ".
    return (cat in ("Cc", "Cf", "Zl", "Zp") and c != "\n") or (cat == "Zs" and c != " ")


def reveal(text: str) -> str:
    """Text the owner approves, with nothing hidden: tab, CR, VT, FF as visible marks,
    every other control, format, odd space or blank-drawing character as <U+XXXX>.
    Newline and the plain space stay. Unlike strip_controls nothing is dropped: what the
    command really contains must show, and an escape shown as <U+001B> cannot act."""
    if not any(_hidden(c) for c in text):
        return text
    return "".join(_MARKS.get(c) or f"<U+{ord(c):04X}>" if _hidden(c) else c for c in text)


class Link(NamedTuple):
    """What the app may do with a link: `ok`, the URL to open, and what to show the owner."""
    ok: bool
    url: str
    shown: str  # scheme://host[:port], the host in ASCII (punycode)
    reason: str = ""


def check_link(url: str) -> Link:
    """Decide on a link from agent text before anything opens: http/https only, a host,
    no user name part (https://bank.example@evil.example), IDN hosts as punycode so a
    look-alike shows as what it is. The URL to open is rebuilt with that ASCII host."""
    def no(reason: str) -> Link:
        return Link(False, "", "", reason)
    if any(_hidden(c) for c in url) or " " in url:
        return no("the link contains invisible or space characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return no("the link cannot be read")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return no(f"only http and https links open, not {scheme or 'this'}")
    if "@" in parts.netloc:
        return no("the link has a user name part before the host")
    host = parts.hostname or ""  # lower case, IPv6 without brackets
    if not host:
        return no("the link has no host")
    if ":" in host:
        if not re.fullmatch(r"[0-9a-f:.]+", host):
            return no("the host name is not valid")
        host = f"[{host}]"
    else:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return no("the host name is not valid")
        if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?", host):
            return no("the host name is not valid")
    netloc = host + (f":{port}" if port is not None else "")
    shown = f"{scheme}://{netloc}"
    return Link(True, urlunsplit((scheme, netloc, parts.path, parts.query, parts.fragment)), shown)


def plain_text(text: str, strong: tuple[str, str] = ("", "")) -> str:
    """Markdown the model writes anyway, made readable as plain text.

    The prompt forbids Markdown, but the model slips (laptop round 2), so the front
    end cleans up what it shows instead of trusting the prompt. `strong` wraps what
    was bold (the terminal passes ANSI bold; the app keeps it plain)."""
    text = _FENCE.sub("", text)
    text = _HEADING.sub("", text)
    text = _STRONG.sub(lambda m: f"{strong[0]}{m.group(2)}{strong[1]}", text)
    text = _EM.sub(r"\1", text)
    return _CODE.sub(r"\1", text)


def short(value, n: int = 80) -> str:
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return s if len(s) <= n else s[:n - 1] + "…"


def tool_line(ev: dict) -> str:
    """One line for a tool call event: our tools without the MCP prefix, shell as `shell:`."""
    name, inp = str(ev.get("tool")), ev.get("input") or {}
    if name.startswith("mcp__tuxbutler__"):
        return f"{name[16:]} {short(inp)}" if inp else name[16:]
    if name == "Bash":
        return f"shell: {short(inp.get('command', ''))}"
    return f"{name} {short(inp)}"


def args_line(args: dict) -> str:
    return " ".join(f"{k}={v}" for k, v in (args or {}).items() if v is not None)


def audit_line(r: dict) -> str:
    """One broker audit record, as `tuxbutler log` prints it."""
    args = args_line(r["args"]) if isinstance(r.get("args"), dict) else ""
    return f"{str(r.get('ts', ''))[:19]}  {r.get('status', ''):9} {r.get('action', '')} {args}".rstrip()


_NOW = re.compile(r" \(now (.*)\)$", re.S)


def butler_summary(r: dict) -> str:
    """The summary of an owner-log record. A setting's summary is the approval question,
    asked while the old value was current ("(now X)"); in the log X is the value before."""
    text = str(r.get("summary") or "")
    if text.startswith(("Set ", "Reset ")):
        text = _NOW.sub(r" (before: \1)", text)
    return text


def butler_line(r: dict) -> str:
    """One owner-log record, as `tuxbutler butler-log` prints it."""
    line = f"{str(r.get('ts', ''))[:19]}  {r.get('status', ''):7} {r.get('action', ''):22} {butler_summary(r)}"
    if r.get("error"):
        line += f"  ({r['error']})"
    return line.rstrip()


def link_markup(text: str) -> str:
    """Pango markup for a label: everything escaped, http(s) URLs as <a> links."""
    out, pos = [], 0
    for m in _URL.finditer(text):
        out.append(escape(text[pos:m.start()], quote=False))
        url = m.group(0)
        out.append(f'<a href="{escape(url, quote=True)}">{escape(url, quote=False)}</a>')
        pos = m.end()
    out.append(escape(text[pos:], quote=False))
    return "".join(out)


# --- desktop app: text size (owner's config) ----------------------------------------------
FONT_SCALE_DEFAULT, FONT_SCALE_MIN, FONT_SCALE_MAX, FONT_SCALE_STEP = 100, 70, 200, 10


def app_config_path(env=os.environ) -> str:
    """~/.config/tuxbutler/app.json (XDG_CONFIG_HOME if absolute)."""
    base = env.get("XDG_CONFIG_HOME", "")
    base = base if base.startswith("/") else os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "tuxbutler", "app.json")


def clamp_font_scale(value) -> int:
    """Percent of the normal text size, in steps, within the limits; anything odd -> 100."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return FONT_SCALE_DEFAULT
    value = int(round(value / FONT_SCALE_STEP) * FONT_SCALE_STEP)
    return max(FONT_SCALE_MIN, min(FONT_SCALE_MAX, value))


def next_font_scale(current: int, step: int) -> int:
    """step +1 larger, -1 smaller, 0 back to normal."""
    if step == 0:
        return FONT_SCALE_DEFAULT
    return clamp_font_scale(current + step * FONT_SCALE_STEP)


def _read_app_config(path: str) -> dict:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return {}
    with open(fd, encoding="utf-8", errors="replace") as f:
        try:
            data = json.loads(f.read(64 * 1024))
        except ValueError:
            return {}
    return data if isinstance(data, dict) else {}


def load_font_scale(path: str | None = None) -> int:
    return clamp_font_scale(_read_app_config(path or app_config_path()).get("font_scale",
                                                                            FONT_SCALE_DEFAULT))


def _save_app_setting(key: str, value, path: str | None = None) -> None:
    """Kept with the app's other settings; atomic, owner-only. Raises OSError."""
    path = path or app_config_path()
    data = _read_app_config(path)
    data[key] = value
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def save_font_scale(scale: int, path: str | None = None) -> None:
    _save_app_setting("font_scale", clamp_font_scale(scale), path)


# --- desktop app: send key (owner's config) -----------------------------------------------
SEND_ENTER, SEND_CTRL_ENTER = "enter", "ctrl_enter"


def load_send_key(path: str | None = None) -> str:
    """"enter" (default): Enter sends, Shift+Enter new line. "ctrl_enter": Ctrl+Enter
    sends, Enter new line."""
    value = _read_app_config(path or app_config_path()).get("send_key")
    return SEND_CTRL_ENTER if value == SEND_CTRL_ENTER else SEND_ENTER


def save_send_key(mode: str, path: str | None = None) -> None:
    _save_app_setting("send_key", SEND_CTRL_ENTER if mode == SEND_CTRL_ENTER else SEND_ENTER, path)


def sends_on_enter(mode: str, ctrl: bool, shift: bool) -> bool:
    """For a Return/Enter key press: send (True) or leave it to the text field (new line)."""
    if mode == SEND_CTRL_ENTER:
        return ctrl and not shift
    return not shift


def send_hint(mode: str) -> str:
    if mode == SEND_CTRL_ENTER:
        return "Type your message. Ctrl+Enter sends, Enter starts a new line."
    return "Type your message. Enter sends, Shift+Enter starts a new line."


# --- desktop app: chat history across restarts ----------------------------------------------
# The visible chat, one JSON line per entry, in the owner's state dir (0600). The agent
# never sees this file; "New conversation" (button or /new) empties it.
HISTORY_KINDS = ("user", "agent", "tool", "error", "card")
HISTORY_KEEP = 1000  # entries restored; older ones are dropped when the file is trimmed
HISTORY_MAX_TEXT = 64 * 1024
HISTORY_MAX_READ = 8 * 1024 * 1024


def history_path(env=os.environ) -> str:
    """~/.local/state/tuxbutler/chat-history.jsonl (XDG_STATE_HOME if absolute)."""
    base = env.get("XDG_STATE_HOME", "")
    base = base if base.startswith("/") else os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "tuxbutler", "chat-history.jsonl")


def _history_entry(kind, text) -> dict | None:
    if kind not in HISTORY_KINDS or not isinstance(text, str):
        return None
    return {"kind": kind, "text": strip_controls(text[:HISTORY_MAX_TEXT])}


def load_history(path: str | None = None) -> list[dict]:
    """The last HISTORY_KEEP entries, sanitised again (the file is plain text in the home);
    unreadable lines are skipped, a missing file is an empty chat."""
    path = path or history_path()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return []
    with open(fd, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size > HISTORY_MAX_READ:
            f.seek(size - HISTORY_MAX_READ)
            f.readline()  # a cut line
        raw = f.read(HISTORY_MAX_READ)
    out = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        entry = _history_entry(data.get("kind"), data.get("text")) if isinstance(data, dict) else None
        if entry is not None:
            out.append(entry)
    return out[-HISTORY_KEEP:]


def append_history(kind: str, text: str, path: str | None = None) -> None:
    """One entry at the end; owner-only. Raises OSError."""
    entry = _history_entry(kind, text)
    if entry is None:
        return
    path = path or history_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def trim_history(entries: list[dict], path: str | None = None) -> None:
    """Rewrite the file with just these entries (at start, so it does not grow without end).
    Atomic, owner-only. Raises OSError."""
    path = path or history_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def clear_history(path: str | None = None) -> None:
    """Raises OSError except for a file that is not there."""
    try:
        os.unlink(path or history_path())
    except FileNotFoundError:
        pass


def font_css(scale: int) -> str:
    """CSS for the window's text size; children inherit it, relative sizes (captions,
    headings) scale along."""
    return f"window.tb-window {{ font-size: {clamp_font_scale(scale)}%; }}"


# --- desktop app: optional runtime statistics (TUXBUTLER_APP_STATS=1) ---------------------
STATS_ENV = "TUXBUTLER_APP_STATS"
STATS_EVERY = 25  # messages
STATS_SECONDS = 60


def stats_enabled(env=os.environ) -> bool:
    return env.get(STATS_ENV) == "1"


def rss_bytes(statm: str = "/proc/self/statm") -> int | None:
    """Resident set size of this process from /proc/self/statm (second field, in pages)."""
    try:
        with open(statm, encoding="ascii") as f:
            fields = f.read(200).split()
        return int(fields[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def stats_line(messages: int, widgets: int, rss: int | None, last_ms: float | None) -> str:
    mib = f"{rss / 1048576:.1f} MiB" if rss is not None else "unknown"
    last = f"{last_ms:.1f} ms" if last_ms is not None else "none yet"
    return (f"tuxbutler-app stats: messages={messages} widgets={widgets} rss={mib} "
            f"last_append_scroll={last}")
