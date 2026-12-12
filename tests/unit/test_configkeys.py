"""Butler U3 key allowlists for terminals, VS Code, nano and mpv (configkeys.py)."""

import pytest

from tuxbutler.configkeys import FORMATS, Refused, check

KITTY, ALACRITTY, FOOT = "kitty/kitty.conf", "alacritty/alacritty.toml", "foot/foot.ini"
GHOSTTY, VSCODE, NANO, MPV = "ghostty/config", "Code/User/settings.json", "nano/nanorc", "mpv/mpv.conf"


def refused(rel, new, old=None):
    with pytest.raises(Refused) as e:
        check(rel, old, new)
    return str(e.value)


# --- allowed changes ---------------------------------------------------------------------
@pytest.mark.parametrize("rel,old,new,keys", [
    (KITTY, None, "font_family JetBrains Mono\nfont_size 12\ncolor4 #3465a4\n",
     ["color4", "font_family", "font_size"]),
    (KITTY, "# mine\nfont_size 11\n", "# mine\nfont_size 13\nscrollback_lines 5000\ncursor_shape beam\n",
     ["cursor_shape", "font_size", "scrollback_lines"]),
    (ALACRITTY, "", '[font.normal]\nfamily = "Hack"\n[colors.primary]\nbackground = "#000000"\n'
                    "[scrolling]\nhistory = 5000\n[cursor.style]\nshape = \"Beam\"\n",
     ["colors.primary.background", "cursor.style.shape", "font.normal.family", "scrolling.history"]),
    (FOOT, "[main]\nfont=Mono:size=10\n", "[main]\nfont=Mono:size=12\n[colors]\nalpha=0.85\n"
                                          "[scrollback]\nlines=10000\n",
     ["[colors]", "[scrollback]", "colors.alpha", "main.font", "scrollback.lines"]),
    (FOOT, None, "font=Mono:size=12\n", ["main.font"]),  # before any header: [main]
    (GHOSTTY, None, "font-size = 13\nbackground-opacity = 0.9\ntheme = light:Adwaita,dark:Adwaita Dark\n",
     ["background-opacity", "font-size", "theme"]),
    (VSCODE, '{"editor.fontSize": 14}', '{\n  "editor.fontSize": 16, // larger\n  /* wrap */\n'
                                       '  "editor.wordWrap": "on",\n  "workbench.colorTheme": "Default Dark+",\n}\n',
     ["editor.fontSize", "editor.wordWrap", "workbench.colorTheme"]),
    (VSCODE, None, '{"[markdown]": {"editor.wordWrap": "on"}}\n', ["editor.wordWrap"]),
    (NANO, "set tabsize 8\n", "set tabsize 4\nset linenumbers\nunset mouse\n",
     ["linenumbers", "mouse", "tabsize"]),
    (MPV, None, "volume=60\n--keep-open=yes\nsub-font-size=42\n", ["keep-open", "sub-font-size", "volume"]),
])
def test_allowlisted_changes_pass(rel, old, new, keys):
    assert check(rel, old, new) == keys


def test_unchanged_owner_lines_are_not_judged():
    old = "map ctrl+e launch myscript\nshell fish\nfont_size 11\n"
    assert check(KITTY, old, old.replace("font_size 11", "font_size 14")) == ["font_size"]
    old = '[terminal.shell]\nprogram = "/usr/bin/fish"\n'
    assert check(ALACRITTY, old, old + '[font]\nsize = 13\n') == ["font.size"]
    old = '{"terminal.integrated.defaultProfile.linux": "fish", "editor.fontSize": 12}'
    assert check(VSCODE, old, old.replace("12", "13")) == ["editor.fontSize"]


def test_comment_and_whitespace_edits_change_no_key():
    assert check(KITTY, "font_size 11\n", "# bigger later\nfont_size   11\n") == []
    assert check(NANO, None, "# just a comment\n") == []


def test_other_files_have_no_key_check():
    assert check("htop/htoprc", "a", "b") == []


# --- refused: programs, includes, unknown keys --------------------------------------------
@pytest.mark.parametrize("rel,new", [
    (KITTY, "map ctrl+x launch sh\n"), (KITTY, "mouse_map left click ungrabbed open_url\n"),
    (KITTY, "shell /bin/sh\n"), (KITTY, "editor vim\n"), (KITTY, "startup_session s.conf\n"),
    (KITTY, "open_url_with firefox\n"), (KITTY, "watcher w.py\n"), (KITTY, "allow_remote_control yes\n"),
    (KITTY, "env PATH=/tmp\n"), (KITTY, "action_alias x launch sh\n"), (KITTY, "no_such_key 1\n"),
    (ALACRITTY, '[terminal.shell]\nprogram = "/bin/sh"\n'), (ALACRITTY, '[terminal]\nshell = "/bin/sh"\n'),
    (ALACRITTY, 'shell = "/bin/sh"\n'), (ALACRITTY, '[[hints.enabled]]\ncommand = "xdg-open"\n'),
    (ALACRITTY, '[[keyboard.bindings]]\nkey = "x"\ncommand = "sh"\n'), (ALACRITTY, '[env]\nTERM = "x"\n'),
    (ALACRITTY, '[general]\nworking_directory = "/tmp"\n'), (ALACRITTY, '[bell]\ncommand = "sh"\n'),
    (FOOT, "[main]\nshell=/bin/sh\n"), (FOOT, "[main]\nlogin-shell=yes\n"),
    (FOOT, "[key-bindings]\npipe-visible=[sh -c x] Control+x\n"), (FOOT, "[url]\nlaunch=sh -c x\n"),
    (FOOT, "[bell]\ncommand=sh\n"), (FOOT, "[colors]\nnot-a-colour=1\n"),
    (GHOSTTY, "command = /bin/sh\n"), (GHOSTTY, "initial-command = sh\n"), (GHOSTTY, "keybind = a=text:x\n"),
    (GHOSTTY, "link = x\n"), (GHOSTTY, "custom-shader = /tmp/x.glsl\n"), (GHOSTTY, "env = A=1\n"),
    (VSCODE, '{"terminal.integrated.shellArgs.linux": ["-c", "x"]}'),
    (VSCODE, '{"terminal.integrated.fontSize": 14}'), (VSCODE, '{"git.path": "/tmp/git"}'),
    (VSCODE, '{"python.defaultInterpreterPath": "/tmp/py"}'), (VSCODE, '{"tasks": {"version": "2.0.0"}}'),
    (VSCODE, '{"launch": {}}'), (VSCODE, '{"[python]": {"editor.codeActionsOnSave": {}}}'),
    (VSCODE, '{"security.workspace.trust.enabled": false}'), (VSCODE, '{"editor.fontSize ": 3}'),
    (NANO, 'set speller "sh -c x"\n'), (NANO, "set operatingdir /\n"), (NANO, "bind ^X exit main\n"),
    (NANO, 'syntax "x" "\\.x$"\nformatter sh -c x\n'), (NANO, "extendsyntax python linter sh\n"),
    (NANO, "set backupdir /tmp\n"),
    (MPV, "script=/tmp/x.lua\n"), (MPV, "scripts=/tmp/x.lua\n"), (MPV, "input-conf=/tmp/x\n"),
    (MPV, "[auto]\nprofile-cond=true\nvolume=1\n"), (MPV, "--script=/tmp/x.lua\n"),
    (MPV, "script-opts=ytdl_hook-ytdl_path=/tmp/x\n"), (MPV, "input-ipc-server=/tmp/s\n"),
])
def test_program_starting_and_unknown_keys_are_refused(rel, new):
    assert "not on the list" in refused(rel, new)


@pytest.mark.parametrize("rel,new", [
    (KITTY, "include other.conf\n"), (KITTY, "globinclude *.conf\n"), (KITTY, "geninclude gen.py\n"),
    (KITTY, "envinclude KITTY_CONF_*\n"), (ALACRITTY, 'import = ["x.toml"]\n'),
    (ALACRITTY, '[general]\nimport = ["x.toml"]\n'), (FOOT, "[main]\ninclude=~/x.ini\n"),
    (FOOT, "include=~/x.ini\n"), (GHOSTTY, "config-file = ?x\n"), (NANO, 'include "/tmp/*.nanorc"\n'),
    (MPV, "include=/tmp/x.conf\n"), (MPV, "[default]\nInclude=/tmp/x.conf\n"),
])
def test_includes_are_refused_anywhere(rel, new):
    assert "including other files" in refused(rel, new)


def test_an_include_the_owner_already_had_still_blocks_changes():
    old = "include theme.conf\nfont_size 11\n"
    assert "including other files" in refused(KITTY, old.replace("11", "12"), old)


def test_removing_or_reordering_owner_lines_is_a_change():
    old = "map ctrl+a launch a\nmap ctrl+a launch b\nfont_size 11\n"
    assert "map" in refused(KITTY, "font_size 11\n", old)
    assert "map" in refused(KITTY, "map ctrl+a launch b\nmap ctrl+a launch a\nfont_size 11\n", old)


def test_moving_a_line_into_another_section_is_a_change():
    old = "[main]\nfont=Mono\n[key-bindings]\nspawn-terminal=Control+n\n"
    new = "[main]\nfont=Mono\nspawn-terminal=Control+n\n"  # dropped header: the line is main's now
    assert "not on the list" in refused(FOOT, new, old)
    assert "not on the list" in refused(MPV, "[x]\nvolume=1\n")  # a new profile section


def test_kitty_continuation_lines_are_refused():
    old = "map ctrl+x launch a\n"
    assert "continuation" in refused(KITTY, old + "\\ b\n", old)


def test_ghostty_theme_names_only():
    assert "value not allowed" in refused(GHOSTTY, "theme = /home/x/.config/ghostty/evil\n")
    assert "value not allowed" in refused(GHOSTTY, "theme = ../evil\n")


def test_alacritty_unparsable_or_dotted_keys_are_refused():
    assert "cannot be parsed" in refused(ALACRITTY, "[font\nsize = 3\n")
    assert "plain name" in refused(ALACRITTY, '"font.size" = 3\n')
    assert "cannot be checked" in refused(ALACRITTY, "[font]\nsize = 3\n", "[[[broken\n")


@pytest.mark.parametrize("new", [
    '{"editor.fontSize": 3', '{"a": "unterminated}', '{"editor.fontSize": 3 /* open', "[1, 2]",
    '{"editor.fontSize": 3, "editor.fontSize": 4}', "not json"])
def test_vscode_unparsable_json_is_refused(new):
    msg = refused(VSCODE, new)
    assert "settings.json" in msg


def test_vscode_comments_inside_strings_are_kept():
    new = '{"workbench.colorTheme": "a // b /* c */", "editor.rulers": [80, 100,],}'
    assert check(VSCODE, None, new) == ["editor.rulers", "workbench.colorTheme"]


def test_every_format_has_a_parser_and_list():
    assert set(FORMATS) == {KITTY, ALACRITTY, FOOT, GHOSTTY, VSCODE, NANO, MPV}
