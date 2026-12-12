"""Text shown to the owner, independent of the front end (terminal or desktop app).

No GUI imports here: the app's pure helpers live here so they are testable without gi.
"""

from __future__ import annotations

import json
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


def butler_line(r: dict) -> str:
    """One owner-log record, as `tuxbutler butler-log` prints it."""
    line = f"{str(r.get('ts', ''))[:19]}  {r.get('status', ''):7} {r.get('action', ''):22} {r.get('summary') or ''}"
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
