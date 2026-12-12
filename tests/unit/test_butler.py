"""Butler U1 to U3: allowlists, owner log, undo, terminal front end (concept-butler §3)."""

import json
import os
import stat

import pytest

from tuxbutler import butler as bt
from tuxbutler import tools
from tuxbutler.butler import CUSTOM, MEDIA_KEYS, Butler, Rejected
from tuxbutler.executor import StepResult

IFACE = "org.gnome.desktop.interface"
BG = "org.gnome.desktop.background"


class FakeDesk:
    """gsettings, xdg-mime and gnome-extensions of a pretend session."""

    def __init__(self):
        self.defaults = {(IFACE, "color-scheme"): "'default'",
                         (IFACE, "text-scaling-factor"): "1.0",
                         (BG, "picture-uri"): "'file:///usr/share/backgrounds/warty.png'",
                         ("org.gnome.shell", "favorite-apps"): "['firefox.desktop']",
                         (MEDIA_KEYS, "custom-keybindings"): "@as []",
                         (MEDIA_KEYS, "screensaver"): "['<Super>l']"}
        self.gs = dict(self.defaults)
        self.mime = {"application/pdf": "org.gnome.Evince.desktop"}
        self.on, self.off = {"ding@rastersoft.com"}, {"tiling@example.org"}
        self.calls = []

    def run(self, argv, timeout):
        self.calls.append(argv)
        if argv[0] == "gsettings":
            cmd, schema = argv[1], argv[2]
            if cmd == "list-recursively":
                return StepResult(0, "".join(f"{s} {k} {v}\n" for (s, k), v in self.gs.items() if s == schema))
            key = (schema, argv[3])
            relocatable = schema.startswith(CUSTOM + ":")
            if key not in self.gs and key not in self.defaults and not relocatable:
                return StepResult(1, f"No such key “{argv[3]}”")
            if cmd == "get":
                return StepResult(0, self.gs.get(key, self.defaults.get(key, "''")) + "\n")
            if cmd == "set":
                self.gs[key] = argv[4]
            elif cmd == "reset":
                self.gs.pop(key, None)
                if key in self.defaults:
                    self.gs[key] = self.defaults[key]
            return StepResult(0, "")
        if argv[:3] == ["xdg-mime", "query", "default"]:
            return StepResult(0, self.mime.get(argv[3], "") + "\n")
        if argv[:2] == ["xdg-mime", "default"]:
            self.mime[argv[3]] = argv[2]
            return StepResult(0, "")
        if argv[:2] == ["gnome-extensions", "list"]:
            return StepResult(0, "".join(u + "\n" for u in (self.on if argv[2] == "--enabled" else self.off)))
        if argv[0] == "gnome-extensions":
            (self.on.add if argv[1] == "enable" else self.on.discard)(argv[2])
            (self.off.discard if argv[1] == "enable" else self.off.add)(argv[2])
            return StepResult(0, "")
        return StepResult(127, "unexpected")


DESKTOP = "[Desktop Entry]\nType=Application\nName={name}\nComment=Does things\nExec={exec}\n{extra}"


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".config").mkdir(parents=True)
    return h


@pytest.fixture
def desk():
    return FakeDesk()


@pytest.fixture
def b(tmp_path, home, desk):
    sysapps = tmp_path / "usr/share/applications"
    (sysapps / "kde").mkdir(parents=True)
    for did, name, extra in [("firefox", "Firefox", ""), ("org.gnome.Evince", "Document Viewer", ""),
                             ("signal", "Signal", ""), ("helper", "Helper", "NoDisplay=true\n"),
                             ("gone", "Gone", "Hidden=true\n")]:
        (sysapps / f"{did}.desktop").write_text(DESKTOP.format(name=name, exec=did, extra=extra))
    (sysapps / "kde" / "okular.desktop").write_text(DESKTOP.format(name="Okular", exec="okular", extra=""))
    userapps = home / ".local/share/applications"
    userapps.mkdir(parents=True)
    (userapps / "signal.desktop").write_text(DESKTOP.format(name="Signal (mine)", exec="signal", extra=""))
    auto = tmp_path / "etc/xdg/autostart"
    auto.mkdir(parents=True)
    (auto / "tracker.desktop").write_text(DESKTOP.format(name="Tracker", exec="tracker", extra=""))
    return Butler(home=str(home), runner=desk,
                  data_dirs=[str(home / ".local/share"), str(tmp_path / "usr/share")],
                  system_autostart=str(auto))


def ok(b, action, **args):
    res = b.run(b.classify(action, args))
    assert res["status"] == "ok", res
    return res["output"]


def rejected(b, action, **args):
    with pytest.raises(Rejected) as e:
        b.classify(action, args)
    return str(e.value)


# --- shape and allowlist ---------------------------------------------------------------
def test_unknown_actions_and_arguments_are_rejected(b):
    rejected(b, "user.shell", cmd="ls")
    rejected(b, "user.setting_get", schema=IFACE, key="color-scheme", extra="x")
    rejected(b, "user.setting_get", schema=IFACE)
    rejected(b, "user.setting_get", schema=IFACE, key=5)
    with pytest.raises(Rejected):
        b.classify("user.setting_get", ["x"])


@pytest.mark.parametrize("schema,key", [
    (IFACE, "color-scheme"), ("org.gnome.desktop.a11y.magnifier", "mag-factor"),
    ("org.gnome.desktop.a11y", "always-show-universal-access-status"),
    ("org.gnome.desktop.screensaver", "lock-delay"), ("org.gnome.shell", "favorite-apps"),
    (MEDIA_KEYS, "screensaver"), ("org.gnome.desktop.notifications", "show-banners")])
def test_allowlist_accepts(b, schema, key):
    assert b._allowed(schema, key)


@pytest.mark.parametrize("schema,key", [
    ("org.gnome.desktop.privacy", "remember-recent-files"),
    ("org.gnome.shell", "enabled-extensions"), ("org.gnome.shell", "disabled-extensions"),
    (MEDIA_KEYS, "custom-keybindings"), ("org.gnome.desktop.screensaver", "user-switch-enabled"),
    ("org.gnome.nautilus.preferences", "recursive-search"), ("org.gnome.desktop.a11yx", "x"),
    ("org.gnome.desktop.notifications.application", "enable"), ("ca.desrt.dconf-editor", "x"),
    ("org.gnome.desktop.interface/../privacy", "x"), (IFACE, "Color"), (IFACE, "-x"),
    ("org.gnome.desktop.lockdown", "disable-lock-screen")])
def test_allowlist_rejects(b, schema, key):
    rejected(b, "user.setting_get", schema=schema, key=key)


def test_setting_list_filters_hidden_keys(b, desk):
    desk.gs[("org.gnome.shell", "enabled-extensions")] = "['x@y']"
    out = ok(b, "user.setting_list", schema="org.gnome.shell")
    assert "favorite-apps" in out and "enabled-extensions" not in out


def test_setting_set_is_approve_and_undoable(b, desk, home):
    req = b.classify("user.setting_set", {"schema": IFACE, "key": "color-scheme", "value": "'prefer-dark'"})
    assert req.tier == "approve" and "prefer-dark" in req.summary and "'default'" in req.summary
    assert b.run(req)["status"] == "ok"
    assert desk.gs[(IFACE, "color-scheme")] == "'prefer-dark'"
    assert ["gsettings", "set", IFACE, "color-scheme", "'prefer-dark'"] in desk.calls
    assert b.undo_last()["status"] == "ok"
    assert desk.gs[(IFACE, "color-scheme")] == "'default'"
    assert b.undo_last() == {"status": "rejected", "error": "nothing to undo"}


def test_setting_set_rejects_unknown_key_and_bad_values(b):
    assert "unknown setting" in rejected(b, "user.setting_set", schema=IFACE, key="no-such", value="1")
    rejected(b, "user.setting_set", schema=IFACE, key="color-scheme", value="x" * 1001)
    rejected(b, "user.setting_set", schema=IFACE, key="color-scheme", value="'a'\n'b'")
    rejected(b, "user.setting_set", schema=IFACE, key="color-scheme", value="")


def test_setting_reset_undo(b, desk):
    desk.gs[(IFACE, "text-scaling-factor")] = "1.25"
    ok(b, "user.setting_reset", schema=IFACE, key="text-scaling-factor")
    assert desk.gs[(IFACE, "text-scaling-factor")] == "1.0"
    b.undo_last()
    assert desk.gs[(IFACE, "text-scaling-factor")] == "1.25"


@pytest.mark.parametrize("value", [
    "'file:///usr/share/backgrounds/../../../home/me/secret.jpg'",
    "'file:///usr/share/backgrounds/a/../../x.jpg'",
    "'file:///usr/share/backgrounds/%2e%2e/x.jpg'",
    "'file:///home/me/Pictures/cat.jpg'", "'file:///usr/share/backgrounds/'",
    "'file:///usr/share/backgrounds//x.jpg'", "'https://example.org/x.jpg'",
    "'file:///usr/share/backgrounds/x.jpg' ", "'file:///usr/share/backgrounds/x.jpg\"",
])
def test_picture_uri_only_from_system_backgrounds(b, value):
    rejected(b, "user.setting_set", schema=BG, key="picture-uri", value=value)


def test_picture_uri_is_normalised(b, desk):
    req = b.classify("user.setting_set", {"schema": BG, "key": "picture-uri",
                                          "value": "file:///usr/share/backgrounds/ubuntu/Numbat.png"})
    assert req.args["value"] == "'file:///usr/share/backgrounds/ubuntu/Numbat.png'"


def test_reads_scrub_home_paths_and_are_not_logged(b, desk, home):
    desk.gs[(BG, "picture-uri")] = "'file:///home/alice/Pictures/holiday.jpg'"
    out = ok(b, "user.setting_get", schema=BG, key="picture-uri")
    assert "alice" not in out and "holiday" not in out
    assert b.classify("user.setting_get", {"schema": BG, "key": "picture-uri"}).tier == "read"
    assert b.history() == []


def test_session_info(b, monkeypatch):
    monkeypatch.setenv("XDG_SESSION_TYPE", "x11")
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "ubuntu:GNOME")
    assert ok(b, "user.session_info") == "session type: x11\ndesktop: ubuntu:GNOME"
    monkeypatch.setenv("XDG_SESSION_TYPE", "x11; rm -rf ~")
    assert "unknown" in ok(b, "user.session_info")


# --- shortcuts -----------------------------------------------------------------------------
def test_shortcut_command_is_always_gtk_launch(b, desk):
    req = b.classify("user.shortcut_add", {"name": "Terminal", "binding": "<Super>t", "app": "firefox"})
    assert req.tier == "approve" and "Firefox" in req.summary
    b.run(req)
    path = f"{bt.CUSTOM_DIR}tuxbutler-0/"
    assert desk.gs[(f"{CUSTOM}:{path}", "command")] == "'gtk-launch firefox.desktop'"
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == f"['{path}']"
    sets = [c for c in desk.calls if c[:2] == ["gsettings", "set"] and c[3] == "command"]
    assert all(c[4].startswith("'gtk-launch ") for c in sets)
    # No free command: not installed, shell syntax, quotes in the name, odd bindings.
    for app in ("rm -rf ~", "sh;x", "nope", "../../bin/sh", "-x"):
        rejected(b, "user.shortcut_add", name="X", binding="<Super>x", app=app)
    rejected(b, "user.shortcut_add", name="it's", binding="<Super>x", app="firefox")
    rejected(b, "user.shortcut_add", name="X", binding="<Super>x; rm", app="firefox")
    assert "exists already" in rejected(b, "user.shortcut_add", name="Terminal", binding="<Super>y", app="firefox")


def test_shortcut_add_undo_and_remove_undo(b, desk):
    own = f"{bt.CUSTOM_DIR}custom0/"
    desk.gs[(MEDIA_KEYS, "custom-keybindings")] = f"['{own}']"
    desk.gs[(f"{CUSTOM}:{own}", "name")] = "'Backup'"
    desk.gs[(f"{CUSTOM}:{own}", "binding")] = "'<Super>b'"
    desk.gs[(f"{CUSTOM}:{own}", "command")] = "'/home/alice/bin/secret-backup.sh'"
    ok(b, "user.shortcut_add", name="Browser", binding="<Super>w", app="firefox.desktop")
    ours = f"{bt.CUSTOM_DIR}tuxbutler-0/"
    listing = ok(b, "user.shortcut_list")
    assert "Browser | <Super>w | firefox.desktop" in listing and "secret-backup" not in listing
    assert "Backup | <Super>b | (the owner's own shortcut)" in listing
    assert "not made by tuxbutler" in rejected(b, "user.shortcut_remove", name="Backup")
    ok(b, "user.shortcut_remove", name="Browser")
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == f"['{own}']"
    assert (f"{CUSTOM}:{ours}", "command") not in desk.gs
    b.undo_last()  # undo the removal
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == f"['{own}', '{ours}']"
    assert desk.gs[(f"{CUSTOM}:{ours}", "command")] == "'gtk-launch firefox.desktop'"
    b.undo_last()  # undo the add
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == f"['{own}']"
    assert (f"{CUSTOM}:{ours}", "name") not in desk.gs


# --- apps, default apps -----------------------------------------------------------------------
def test_apps_list(b):
    out = ok(b, "user.apps_list")
    assert "firefox.desktop  Firefox - Does things" in out
    assert "kde-okular.desktop  Okular" in out
    assert "Signal (mine)" in out and "signal.desktop  Signal -" not in out  # user dir wins
    assert "helper.desktop" not in out and "gone.desktop" not in out
    assert "Exec" not in out


@pytest.mark.parametrize("mime", ["x-scheme-handler/ssh", "x-scheme-handler/file", "pdf",
                                  "-x/y", "application/pdf;rm", "../x/y"])
def test_mime_validation(b, mime):
    rejected(b, "user.default_app_get", mime=mime)


def test_default_app_set_and_undo(b, desk, home):
    assert ok(b, "user.default_app_get", mime="application/pdf") == "org.gnome.Evince.desktop"
    req = b.classify("user.default_app_set", {"mime": "application/pdf", "app": "kde-okular"})
    assert req.tier == "approve" and "Okular" in req.summary
    b.run(req)
    assert desk.mime["application/pdf"] == "kde-okular.desktop"
    b.undo_last()
    assert desk.mime["application/pdf"] == "org.gnome.Evince.desktop"
    rejected(b, "user.default_app_set", mime="application/pdf", app="vim")


def test_default_app_undo_without_previous_default(b, desk, home):
    ok(b, "user.default_app_set", mime="x-scheme-handler/https", app="firefox")
    (home / ".config/mimeapps.list").write_text(
        "[Default Applications]\nx-scheme-handler/https=firefox.desktop\ntext/plain=gedit.desktop\n"
        "[Added Associations]\nx-scheme-handler/https=firefox.desktop\n")
    assert b.undo_last()["status"] == "ok"
    text = (home / ".config/mimeapps.list").read_text()
    assert "[Default Applications]\ntext/plain=gedit.desktop" in text
    assert "[Added Associations]\nx-scheme-handler/https=firefox.desktop" in text


# --- autostart ----------------------------------------------------------------------------------
def test_autostart_add_copies_verbatim_and_undo(b, home, tmp_path):
    req = b.classify("user.autostart_add", {"app": "firefox"})
    assert req.tier == "approve"
    b.run(req)
    f = home / ".config/autostart/firefox.desktop"
    src = (tmp_path / "usr/share/applications/firefox.desktop").read_text()
    assert f.read_text() == src.replace("[Desktop Entry]\n", "[Desktop Entry]\nX-Tuxbutler=true\n")
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert "added by tuxbutler" in ok(b, "user.autostart_list")
    assert "already" in rejected(b, "user.autostart_add", app="firefox")
    b.undo_last()
    assert not f.exists()


def test_autostart_remove_only_own_entries(b, home):
    auto = home / ".config/autostart"
    auto.mkdir()
    (auto / "signal.desktop").write_text(DESKTOP.format(name="Signal", exec="signal", extra=""))
    assert "not added by tuxbutler" in rejected(b, "user.autostart_remove", app="signal")
    ok(b, "user.autostart_add", app="firefox")
    ok(b, "user.autostart_remove", app="firefox.desktop")
    assert not (auto / "firefox.desktop").exists()
    b.undo_last()
    assert "X-Tuxbutler=true" in (auto / "firefox.desktop").read_text()
    assert "does not start" in rejected(b, "user.autostart_remove", app="nothing")


def test_autostart_remove_system_entry_by_override(b, home):
    assert "tracker.desktop  Tracker  [on, system]" in ok(b, "user.autostart_list")
    req = b.classify("user.autostart_remove", {"app": "tracker"})
    assert "system entry" in req.summary
    b.run(req)
    over = (home / ".config/autostart/tracker.desktop").read_text()
    assert "Hidden=true" in over and "X-Tuxbutler=true" in over and "Exec=tracker" in over
    assert "[off, added by tuxbutler]" in ok(b, "user.autostart_list")
    b.undo_last()
    assert not (home / ".config/autostart/tracker.desktop").exists()


def test_autostart_folder_symlink_is_refused(b, home, tmp_path):
    (tmp_path / "elsewhere").mkdir()
    (home / ".config/autostart").symlink_to(tmp_path / "elsewhere")
    assert "symlink" in rejected(b, "user.autostart_add", app="firefox")  # before any question
    assert not os.listdir(tmp_path / "elsewhere")


# --- extensions ----------------------------------------------------------------------------------
def test_extensions_enable_and_undo(b, desk):
    out = ok(b, "user.extension_list")
    assert "ding@rastersoft.com  enabled" in out and "tiling@example.org  disabled" in out
    ok(b, "user.extension_enable", uuid="tiling@example.org")
    assert "tiling@example.org" in desk.on
    b.undo_last()
    assert "tiling@example.org" not in desk.on
    ok(b, "user.extension_disable", uuid="ding@rastersoft.com")
    b.undo_last()
    assert "ding@rastersoft.com" in desk.on
    rejected(b, "user.extension_enable", uuid="nope@example.org")
    rejected(b, "user.extension_enable", uuid="--help")


# --- U3 config files -----------------------------------------------------------------------------
def test_config_paths_are_an_exact_allowlist(b):
    for app, file in [("..", ".ssh/id_rsa"), ("kitty", "../../.bashrc"), ("Code/User/../../..", ".gnupg"),
                      ("kitty", "other.conf"), ("autostart", "x.desktop"), ("mozilla", "firefox")]:
        for action in ("user.config_read", "user.config_write"):
            args = {"app": app, "file": file} | ({"content": "x"} if action.endswith("write") else {})
            assert "not on the butler's list" in rejected(b, action, **args)


def test_config_read_needs_approval(b, home):
    (home / ".config/kitty").mkdir()
    (home / ".config/kitty/kitty.conf").write_text("font_size 11\n")
    req = b.classify("user.config_read", {"app": "kitty", "file": "kitty.conf"})
    assert req.tier == "approve"
    assert b.run(req) == {"status": "ok", "output": "font_size 11\n"}
    assert b.history() == []


def test_config_write_shows_diff_keeps_mode_and_undo(b, home):
    d = home / ".config/kitty"
    d.mkdir()
    f = d / "kitty.conf"
    f.write_text("font_size 11\nshell fish\n")
    f.chmod(0o644)
    req = b.classify("user.config_write", {"app": "kitty", "file": "kitty.conf",
                                           "content": "font_size 13\nshell fish\n"})
    assert req.tier == "approve_diff"
    assert "-font_size 11" in req.diff and "+font_size 13" in req.diff
    assert b.run(req)["status"] == "ok"
    assert f.read_text() == "font_size 13\nshell fish\n"
    assert stat.S_IMODE(f.stat().st_mode) == 0o644
    assert [p.name for p in d.iterdir()] == ["kitty.conf"]  # no temp file left
    log = b.history()[-1]
    assert log["args"]["content"] == "<24 bytes>" and log["old"]["content"] == "font_size 11\nshell fish\n"
    b.undo_last()
    assert f.read_text() == "font_size 11\nshell fish\n"


def test_config_write_new_file_and_undo_deletes(b, home):
    ok(b, "user.config_write", app="Code", file="User/settings.json", content="{}\n")
    f = home / ".config/Code/User/settings.json"
    assert f.read_text() == "{}\n" and stat.S_IMODE(f.stat().st_mode) == 0o600
    b.undo_last()
    assert not f.exists()


def test_config_undo_leaves_later_owner_edits_alone(b, home):
    ok(b, "user.config_write", app="nano", file="nanorc", content="set mouse\n")
    (home / ".config/nano/nanorc").write_text("set mouse\nset linenumbers\n")
    assert b.undo_last()["status"] == "failed"
    assert (home / ".config/nano/nanorc").read_text() == "set mouse\nset linenumbers\n"


def test_config_changed_after_approval_is_not_written(b, home):
    req = b.classify("user.config_write", {"app": "nano", "file": "nanorc", "content": "set mouse\n"})
    (home / ".config/nano").mkdir()
    (home / ".config/nano/nanorc").write_text("mine\n")
    assert b.run(req)["status"] == "failed"
    assert (home / ".config/nano/nanorc").read_text() == "mine\n"


def test_config_symlinks_are_refused(b, home, tmp_path):
    secret = tmp_path / "secret"
    secret.mkdir()
    (secret / "kitty.conf").write_text("private\n")
    (home / ".config/kitty").symlink_to(secret)  # folder symlink
    for action, extra in (("user.config_read", {}), ("user.config_write", {"content": "x\n"})):
        try:
            res = b.run(b.classify(action, {"app": "kitty", "file": "kitty.conf", **extra}))
        except Rejected as e:
            res = {"status": "rejected", "error": str(e)}
        assert res["status"] == "rejected" and "symlink" in res["error"]
    assert (secret / "kitty.conf").read_text() == "private\n"
    (home / ".config/mpv").mkdir()
    (home / ".config/mpv/mpv.conf").symlink_to(secret / "kitty.conf")  # file symlink
    assert "symlink" in rejected(b, "user.config_write", app="mpv", file="mpv.conf", content="x\n")
    assert b.run(b.classify("user.config_read", {"app": "mpv", "file": "mpv.conf"}))["status"] == "rejected"


def test_config_dir_symlink_is_refused(tmp_path, desk):
    home = tmp_path / "h"
    home.mkdir()
    (tmp_path / "real").mkdir()
    (home / ".config").symlink_to(tmp_path / "real")
    b = Butler(home=str(home), runner=desk, data_dirs=[])
    assert "symlink" in rejected(b, "user.config_write", app="nano", file="nanorc", content="x\n")


def test_config_size_cap_and_text_only(b, home):
    big = "x" * (bt.MAX_CONFIG + 1)
    assert "KiB" in rejected(b, "user.config_write", app="nano", file="nanorc", content=big)
    rejected(b, "user.config_write", app="nano", file="nanorc", content="a\x00b")
    (home / ".config/nano").mkdir()
    (home / ".config/nano/nanorc").write_text(big)
    assert "KiB" in b.run(b.classify("user.config_read", {"app": "nano", "file": "nanorc"}))["error"]
    (home / ".config/nano/nanorc").write_bytes(b"\xff\xfe")
    assert "UTF-8" in b.run(b.classify("user.config_read", {"app": "nano", "file": "nanorc"}))["error"]


# --- owner log and undo ----------------------------------------------------------------------------
def test_owner_log_permissions_and_history(b, home):
    ok(b, "user.setting_set", schema=IFACE, key="color-scheme", value="'prefer-dark'")
    log = home / ".local/state/tuxbutler/butler.jsonl"
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    rec = json.loads(log.read_text().splitlines()[0])
    assert rec["action"] == "user.setting_set" and rec["old"] == {"value": "'default'"} and rec["ts"]
    b.undo_last()
    assert [r["action"] for r in b.history()] == ["user.setting_set", "undo"]


def test_undo_goes_back_one_change_at_a_time(b, desk):
    ok(b, "user.setting_set", schema=IFACE, key="color-scheme", value="'prefer-dark'")
    ok(b, "user.setting_set", schema=IFACE, key="color-scheme", value="'prefer-light'")
    req = b.classify("user.undo", {})
    assert req.tier == "approve" and "prefer-light" in req.summary
    assert b.run(req)["status"] == "ok"
    assert desk.gs[(IFACE, "color-scheme")] == "'prefer-dark'"
    b.undo_last()
    assert desk.gs[(IFACE, "color-scheme")] == "'default'"
    assert "nothing to undo" in rejected(b, "user.undo")


def test_state_dir_respects_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    assert Butler(runner=FakeDesk(), data_dirs=[]).log_path == str(tmp_path / "st/tuxbutler/butler.jsonl")


def test_runner_env_is_clean(monkeypatch):
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    env = bt.Runner().env()
    assert env["DBUS_SESSION_BUS_ADDRESS"] and env["XDG_RUNTIME_DIR"]
    assert "LD_PRELOAD" not in env and "ANTHROPIC_API_KEY" not in env
    assert env["PATH"] == bt.SAFE_PATH


# --- tools and the terminal front end ------------------------------------------------------------------
def test_every_user_action_is_a_described_tool():
    listed = {t["name"]: t for t in tools.tool_list()}
    for name, (tier, params) in bt.ACTIONS.items():
        assert name in tools.USER_DESCRIPTIONS, name
        t = listed[tools.tool_name(name)]
        assert tools.action_for(t["name"]) == name
        assert set(t["inputSchema"]["required"]) == set(params)
        assert ("Asks the owner first" in t["description"]) == (tier != "read")
    assert set(tools.USER_DESCRIPTIONS) == set(bt.ACTIONS)


def test_chat_butler_answer(b, desk, monkeypatch, capsys):
    from tuxbutler.chat import butler_answer
    asked = []
    answer = iter(["n", "j"])
    monkeypatch.setattr("builtins.input", lambda p="": asked.append(p) or next(answer))
    res = butler_answer(b, {"action": "user.setting_get", "args": {"schema": IFACE, "key": "color-scheme"}})
    assert res == {"status": "ok", "output": "'default'"} and not asked
    assert "butler: read" in capsys.readouterr().out
    args = {"schema": IFACE, "key": "color-scheme", "value": "'prefer-dark'"}
    assert butler_answer(b, {"action": "user.setting_set", "args": args}) == {"status": "denied"}
    assert desk.gs[(IFACE, "color-scheme")] == "'default'"
    assert butler_answer(b, {"action": "user.setting_set", "args": args})["status"] == "ok"
    assert len(asked) == 2 and "Approval needed (your account)" in capsys.readouterr().out
    res = butler_answer(b, {"action": "user.shell", "args": {}})
    assert res["status"] == "rejected" and len(asked) == 2


def test_chat_shows_the_diff_before_asking(b, monkeypatch, capsys):
    from tuxbutler.chat import butler_answer
    monkeypatch.setattr("builtins.input", lambda p="": "n")
    butler_answer(b, {"action": "user.config_write",
                      "args": {"app": "nano", "file": "nanorc", "content": "set mouse\n"}})
    assert "+set mouse" in capsys.readouterr().out
