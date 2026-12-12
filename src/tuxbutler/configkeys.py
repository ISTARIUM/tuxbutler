"""Key allowlists for butler U3 config files of terminals, VS Code, nano and mpv
(concept-butler §9, review 2026-12-12).

These files can start programs (shell, key bindings to commands, hints, scripts, url
launchers, includes), so a change may only touch keys on a per-app allowlist: looks and
comfort (fonts, sizes, colours, opacity, cursor, scrollback, wrapping, autosave). Each
file is parsed in its own format; every key that differs between the old and the proposed
content must be on the list. Unknown keys are refused, include/import directives are
refused anywhere in the new content, and what cannot be parsed safely is refused.
Lines the owner wrote themselves stay untouched and are not judged as long as they keep
their place and wording.
"""

from __future__ import annotations

import json
import re
import tomllib


class Refused(ValueError):
    """The proposed content changes something that is not on the allowlist."""


# One parsed entry: (identity for the diff, key checked against the allowlist, the line).
Entry = tuple[tuple, str, str]


def _rx(*patterns: str) -> re.Pattern:
    return re.compile("|".join(f"(?:{p})" for p in patterns))


# --- line formats --------------------------------------------------------------------------
def _comment(s: str) -> bool:
    # Only '#' counts as a comment. Anything else is parsed as a key: if the app took it
    # for a comment, being stricter costs nothing.
    return not s or s.startswith("#")


def _kitty(text: str) -> list[Entry]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if _comment(s):
            continue
        if s.startswith("\\"):
            # A continuation line extends the line before it, which may be the owner's own
            # `map` line: never judge it on its own.
            raise Refused("kitty continuation lines (starting with \\) are not allowed")
        key = s.split(maxsplit=1)[0]
        out.append(((key,), key, " ".join(s.split())))
    return out


def _ghostty(text: str) -> list[Entry]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if _comment(s):
            continue
        key, _, value = s.partition("=")
        key = key.strip()
        out.append(((key,), key, f"{key} = {value.strip()}"))
    return out


def _ini(text: str, default: str) -> list[Entry]:
    """foot and mpv: `[section]` headers, `key=value` lines. The allowlist key is
    `section.key` (foot) or the bare key (mpv); the identity always has the section."""
    out, section = [], default
    for line in text.splitlines():
        s = line.strip()
        if _comment(s):
            continue
        if s.startswith("["):
            section = s.strip("[]").strip() if s.endswith("]") else s
            out.append(((f"[{section}]",), f"[{section}]", s))
            continue
        key, eq, value = s.partition("=")
        key = key.strip()
        out.append(((section, key), key, f"{key}{eq}{value.strip()}"))
    return out


def _foot(text: str) -> list[Entry]:
    return [(ident, f"{ident[0]}.{key}" if len(ident) == 2 else key, line)
            for ident, key, line in _ini(text, "main")]


def _mpv(text: str) -> list[Entry]:
    out = []
    for ident, key, line in _ini(text, "default"):
        if len(ident) == 2 and key.startswith("--"):
            key = key[2:]
            ident = (ident[0], key)
        out.append((ident, key, line))
    return out


def _nano(text: str) -> list[Entry]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if _comment(s):
            continue
        words = s.split()
        cmd = words[0]
        if cmd in ("set", "unset") and len(words) >= 2:
            # `set x 4` and `unset x` are the same option.
            out.append(((words[1],), words[1], " ".join(words)))
        else:
            out.append(((cmd,), cmd, " ".join(words)))
    return out


# --- structured formats ------------------------------------------------------------------------
def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _flatten(d: dict, prefix: str = "") -> list[Entry]:
    out = []
    for k, v in d.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", k):
            # A quoted key with a dot ("font.size") would read like a nested one.
            raise Refused(f"alacritty.toml: key {k!r} is not a plain name")
        path = f"{prefix}{k}"
        if isinstance(v, dict):
            out += _flatten(v, path + ".")
        else:  # arrays (also arrays of tables) are judged as one value
            out.append(((path,), path, _canon(v)))
    return out


def _alacritty(text: str) -> list[Entry]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise Refused(f"alacritty.toml cannot be parsed: {e}") from None
    return _flatten(data)


def _jsonc(text: str) -> str:
    """VS Code's JSON with comments and trailing commas, as strict JSON. Anything odd
    (unterminated string or comment) is refused rather than guessed."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise Refused("settings.json: unterminated string")
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise Refused("settings.json: unterminated comment")
            out.append(" ")
            i = j + 2
        else:
            out.append(c)
            i += 1
    # Trailing commas: a comma followed only by whitespace and a closing bracket.
    # Strings are kept intact by splitting on them first.
    parts = re.split(r'("(?:[^"\\]|\\.)*")', "".join(out))
    for k in range(0, len(parts), 2):
        parts[k] = re.sub(r",(\s*[}\]])", r"\1", parts[k])
    return "".join(parts)


def _no_duplicates(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise Refused(f"settings.json: key {k} appears twice")
        d[k] = v
    return d


_LANG_BLOCK = re.compile(r"\[[^\]]+\]")


def _vscode(text: str) -> list[Entry]:
    if not text.strip():
        return []
    try:
        data = json.loads(_jsonc(text), object_pairs_hook=_no_duplicates)
    except ValueError as e:
        if isinstance(e, Refused):
            raise
        raise Refused(f"settings.json cannot be parsed safely: {e}") from None
    if not isinstance(data, dict):
        raise Refused("settings.json must be one JSON object")
    out = []
    for k, v in data.items():
        if _LANG_BLOCK.fullmatch(k) and isinstance(v, dict):
            # Language blocks ("[python]": {...}) hold settings too: judge each one.
            out += [((k, ik), ik, _canon(iv)) for ik, iv in v.items()]
        else:
            out.append(((k,), k, _canon(v)))
    return out


# --- allowlists -------------------------------------------------------------------------------------
_KITTY = _rx(
    r"font_family|bold_font|italic_font|bold_italic_font|font_size|font_features",
    r"modify_font|adjust_line_height|adjust_column_width|adjust_baseline|disable_ligatures",
    r"cursor|cursor_text_color|cursor_shape|cursor_beam_thickness|cursor_underline_thickness",
    r"cursor_blink_interval|cursor_stop_blinking_after|cursor_trail",
    r"scrollback_lines|wheel_scroll_multiplier|touch_scroll_multiplier",
    r"foreground|background|selection_foreground|selection_background|color\d{1,3}",
    r"url_color|url_style|mark[123]_(?:foreground|background)",
    r"active_border_color|inactive_border_color|bell_border_color",
    r"active_tab_(?:foreground|background|font_style)|inactive_tab_(?:foreground|background|font_style)",
    r"tab_bar_background|tab_bar_style|tab_bar_edge|tab_bar_align|tab_powerline_style",
    r"background_opacity|background_blur|dynamic_background_opacity|dim_opacity",
    r"window_padding_width|window_margin_width|single_window_margin_width|window_border_width",
    r"draw_minimal_borders|hide_window_decorations|placement_strategy",
    r"remember_window_size|initial_window_width|initial_window_height",
    r"enable_audio_bell|visual_bell_duration|visual_bell_color|window_alert_on_bell",
    r"mouse_hide_wait|copy_on_select|strip_trailing_spaces|focus_follows_mouse",
    r"confirm_os_window_close|sync_to_monitor|text_composition_strategy|box_drawing_scale")
_KITTY_INCLUDES = {"include", "globinclude", "envinclude", "geninclude"}

_GHOSTTY = _rx(
    r"font-family(?:-bold|-italic|-bold-italic)?|font-size|font-feature|font-style(?:-bold|-italic|-bold-italic)?",
    r"font-thicken|font-synthetic-style|adjust-cell-(?:width|height)|adjust-font-baseline",
    r"theme|background|foreground|selection-(?:background|foreground)|palette|minimum-contrast",
    r"bold-is-bright|cursor-color|cursor-text|cursor-opacity|cursor-style|cursor-style-blink",
    r"background-opacity|background-blur(?:-radius)?|unfocused-split-opacity|unfocused-split-fill",
    r"scrollback-limit|window-padding-(?:x|y|balance|color)|window-decoration|window-theme",
    r"window-width|window-height|gtk-titlebar|gtk-tabs-location|gtk-wide-tabs|gtk-adwaita",
    r"mouse-hide-while-typing|mouse-scroll-multiplier|copy-on-select|confirm-close-surface")
_GHOSTTY_INCLUDES = {"config-file"}
# A theme name loads a theme file: names only, no paths.
_GHOSTTY_THEME = re.compile(r"theme = [A-Za-z0-9 _+(),.:-]{1,100}")

_FOOT = _rx(
    r"main\.(?:font|font-bold|font-italic|font-bold-italic|font-size-adjustment|line-height)",
    r"main\.(?:letter-spacing|dpi-aware|pad|initial-window-size-(?:pixels|chars)|initial-window-mode)",
    r"main\.(?:bold-text-in-bright|box-drawings-uses-font-glyphs|underline-offset|underline-thickness)",
    r"colors\.(?:alpha|foreground|background|(?:regular|bright|dim)[0-7]|selection-(?:foreground|background))",
    r"colors\.(?:urls|jump-labels|scrollback-indicator|search-box-(?:no-)?match|flash|flash-alpha|cursor)",
    r"cursor\.(?:style|blink|color|beam-thickness|underline-thickness)",
    r"scrollback\.(?:lines|multiplier|indicator-position|indicator-format)",
    r"mouse\.(?:hide-when-typing|alternate-scroll-mode)",
    r"csd\.(?:preferred|size|color|hide-when-maximized|border-width|border-color|button-width)",
    r"\[(?:main|colors|cursor|scrollback|mouse|csd)\]")

_MPV = _rx(
    r"volume|volume-max|mute|fs|fullscreen|keep-open|loop-file|speed|ontop|border",
    r"autofit|autofit-larger|autofit-smaller|geometry|cursor-autohide|hwdec|deband",
    r"alang|slang|sub-visibility|sub-scale|sub-font|sub-font-size|sub-color|sub-border-color",
    r"sub-border-size|sub-shadow-offset|sub-shadow-color|sub-margin-y|sub-pos|sub-bold",
    r"osd-font|osd-font-size|osd-color|osd-border-color|osd-border-size|osd-bar|osd-level",
    r"osd-duration|osd-on-seek|background|background-color|screenshot-format",
    r"\[default\]")
_MPV_INCLUDES = {"include"}

_NANO = _rx(
    r"autoindent|linenumbers|constantshow|softwrap|atblanks|tabsize|tabstospaces|mouse",
    r"smarthome|breaklonglines|guidestripe|indicator|minibar|stateflags|zap|cutfromcursor",
    r"jumpyscrolling|showcursor|trimblanks|wordbounds|whitespace|boldtext|nohelp",
    r"emptyline|afterends|casesensitive|regexp|nonewlines|bookstyle|zero",
    r"(?:title|status|error|selected|stripe|scroller|number|key|function|prompt|mini|spotlight)color")
_NANO_INCLUDES = {"include"}

_ALACRITTY = _rx(
    r"font\.(?:normal|bold|italic|bold_italic)\.(?:family|style)",
    r"font\.size|font\.(?:offset|glyph_offset)\.[xy]|font\.builtin_box_drawing",
    r"colors\.(?:primary|normal|bright|dim|cursor|vi_mode_cursor|selection|line_indicator|footer_bar)\.[a-z_]+",
    r"colors\.search\.(?:matches|focused_match)\.[a-z_]+|colors\.hints\.(?:start|end)\.[a-z_]+",
    r"colors\.indexed_colors|colors\.draw_bold_text_with_bright_colors|colors\.transparent_background_colors",
    r"window\.(?:opacity|blur|dynamic_padding|decorations|decorations_theme_variant|startup_mode)",
    r"window\.padding\.[xy]|window\.dimensions\.(?:columns|lines)|window\.position\.[xy]",
    r"scrolling\.(?:history|multiplier)",
    r"cursor\.style(?:\.(?:shape|blinking))?|cursor\.vi_mode_style(?:\.(?:shape|blinking))?",
    r"cursor\.(?:blink_interval|blink_timeout|unfocused_hollow|thickness)",
    r"bell\.(?:animation|duration|color)|selection\.save_to_clipboard|mouse\.hide_when_typing")

_VSCODE = _rx(
    r"editor\.(?:fontFamily|fontSize|fontWeight|fontLigatures|lineHeight|letterSpacing)",
    r"editor\.(?:tabSize|insertSpaces|detectIndentation|wordWrap|wordWrapColumn|wrappingIndent)",
    r"editor\.(?:cursorStyle|cursorBlinking|cursorWidth|cursorSmoothCaretAnimation|smoothScrolling)",
    r"editor\.(?:lineNumbers|renderWhitespace|renderLineHighlight|rulers|minimap\.enabled)",
    r"editor\.(?:bracketPairColorization\.enabled|guides\.bracketPairs|guides\.indentation)",
    r"editor\.(?:stickyScroll\.enabled|mouseWheelZoom|tokenColorCustomizations|accessibilitySupport)",
    r"workbench\.(?:colorTheme|iconTheme|productIconTheme|colorCustomizations)",
    r"workbench\.(?:preferredDarkColorTheme|preferredLightColorTheme|startupEditor|tree\.indent)",
    r"workbench\.(?:sideBar\.location|activityBar\.location|editor\.showTabs)",
    r"window\.(?:zoomLevel|titleBarStyle|menuBarVisibility|autoDetectColorScheme)",
    r"files\.(?:autoSave|autoSaveDelay|trimTrailingWhitespace|insertFinalNewline|trimFinalNewlines|eol)",
    r"explorer\.(?:confirmDelete|confirmDragAndDrop)|breadcrumbs\.enabled")
# Never, even if a pattern above were widened by mistake: terminal, paths, tasks, commands.
_VSCODE_NEVER = re.compile(r"^terminal\.|[Pp]ath$|^tasks|^launch|[Cc]ommand|[Ee]xecutable|[Ss]hell")


class Format:
    def __init__(self, parse, allowed: re.Pattern, includes=frozenset(), never: re.Pattern | None = None,
                 value_rules: dict | None = None):
        self.parse, self.allowed, self.includes = parse, allowed, {i.lower() for i in includes}
        self.never, self.value_rules = never, value_rules or {}

    def ok_key(self, key: str) -> bool:
        if self.never is not None and self.never.search(key):
            return False
        return bool(self.allowed.fullmatch(key))


# ~/.config-relative path -> format. Only these files get the key check.
FORMATS: dict[str, Format] = {
    "kitty/kitty.conf": Format(_kitty, _KITTY, _KITTY_INCLUDES),
    "ghostty/config": Format(_ghostty, _GHOSTTY, _GHOSTTY_INCLUDES, value_rules={"theme": _GHOSTTY_THEME}),
    "foot/foot.ini": Format(_foot, _FOOT, {"main.include", "include"}),
    "alacritty/alacritty.toml": Format(_alacritty, _ALACRITTY, {"import"}),
    "Code/User/settings.json": Format(_vscode, _VSCODE, never=_VSCODE_NEVER),
    "nano/nanorc": Format(_nano, _NANO, _NANO_INCLUDES),
    "mpv/mpv.conf": Format(_mpv, _MPV, _MPV_INCLUDES),
}


def _by_ident(entries: list[Entry]) -> dict[tuple, tuple[str, list[str]]]:
    out: dict[tuple, tuple[str, list[str]]] = {}
    for ident, key, line in entries:
        out.setdefault(ident, (key, []))[1].append(line)
    return out


def check(rel: str, old: str | None, new: str) -> list[str]:
    """Raise Refused unless every key that differs between `old` and `new` is on the
    allowlist of `rel`. Returns the changed keys (sorted). Files without a format pass."""
    fmt = FORMATS.get(rel)
    if fmt is None:
        return []
    new_entries = fmt.parse(new)
    try:
        old_entries = fmt.parse(old or "")
    except Refused as e:
        raise Refused(f"the current file cannot be checked ({e}); change it by hand") from None
    # Includes anywhere in the new content, also ones the owner had before: what they pull
    # in is not judged here.
    for _ident, key, _line in new_entries:
        if any(part in fmt.includes for part in key.lower().split(".")):
            raise Refused(f"{key}: including other files is not allowed")
    before, after = _by_ident(old_entries), _by_ident(new_entries)
    changed = set()
    for ident in sorted(before.keys() | after.keys()):
        b, a = before.get(ident), after.get(ident)
        if b is not None and a is not None and b[1] == a[1]:
            continue  # same lines in the same order
        key = (a or b)[0]
        if not fmt.ok_key(key):
            raise Refused(f"{key} is not on the list of keys tuxbutler may change in ~/.config/{rel}")
        rule = fmt.value_rules.get(key)
        if rule is not None and a is not None and not all(rule.fullmatch(line) for line in a[1]):
            raise Refused(f"{key}: value not allowed")
        changed.add(key)
    return sorted(changed)
