"""Text shown to the owner, independent of the front end (terminal or desktop app).

No GUI imports here: the app's pure helpers live here so they are testable without gi.
"""

from __future__ import annotations

import json
import re
from html import escape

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
