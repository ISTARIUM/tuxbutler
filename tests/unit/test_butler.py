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
            # Like the real one: the owner's entry first, then the system default.
            own = self.user_mime().get(argv[3], "").split(";")[0]
            return StepResult(0, (own or self.mime.get(argv[3], "")) + "\n")
        if argv[:2] == ["xdg-mime", "default"]:
            self.write_user_mime(argv[3], argv[2])
            return StepResult(0, "")
        if argv[:2] == ["gnome-extensions", "list"]:
            return StepResult(0, "".join(u + "\n" for u in (self.on if argv[2] == "--enabled" else self.off)))
        if argv[0] == "gnome-extensions":
            (self.on.add if argv[1] == "enable" else self.on.discard)(argv[2])
            (self.off.discard if argv[1] == "enable" else self.off.add)(argv[2])
            return StepResult(0, "")
        return StepResult(127, "unexpected")

    # The owner's ~/.config/mimeapps.list; self.mime holds the system defaults.
    home = None

    def _mimeapps(self):
        return self.home / ".config/mimeapps.list"

    def user_mime(self) -> dict:
        out, section = {}, None
        if self.home is None or not self._mimeapps().exists():
            return out
        for line in self._mimeapps().read_text().splitlines():
            if line.startswith("["):
                section = line
            elif section == "[Default Applications]" and "=" in line:
                k, v = line.split("=", 1)
                out.setdefault(k, v)
        return out

    def write_user_mime(self, mime, app):
        f = self._mimeapps()
        lines = f.read_text().splitlines() if f.exists() else []
        if "[Default Applications]" not in lines:
            lines += ["[Default Applications]"]
        start = lines.index("[Default Applications]")
        end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("[")), len(lines))
        section = [ln for ln in lines[start + 1:end] if not ln.startswith(mime + "=")]
        lines = lines[:start + 1] + [f"{mime}={app}"] + section + lines[end:]
        f.write_text("\n".join(lines) + "\n")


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
    desk.home = home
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
    # The user dir wins, and the owner's own launcher shows its id only (no Name/Comment).
    assert "signal.desktop" in out.splitlines() and "Signal" not in out
    assert "helper.desktop" not in out and "gone.desktop" not in out
    assert "Exec" not in out


def test_apps_list_hides_text_of_launchers_in_xdg_data_home(tmp_path, desk, monkeypatch):
    home, data = tmp_path / "h", tmp_path / "data"
    (data / "applications").mkdir(parents=True)
    (data / "applications/notes.desktop").write_text(
        DESKTOP.format(name="Tax 2026 notes", exec="x", extra="").replace("Does things", "~/private"))
    monkeypatch.setattr(bt.os.path, "expanduser", lambda p: str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    b = Butler(runner=desk, data_dirs=[str(data)])
    out = ok(b, "user.apps_list")
    assert out == "notes.desktop"


@pytest.mark.parametrize("mime", ["x-scheme-handler/ssh", "x-scheme-handler/file", "pdf",
                                  "-x/y", "application/pdf;rm", "../x/y"])
def test_mime_validation(b, mime):
    rejected(b, "user.default_app_get", mime=mime)


def test_default_app_set_and_undo(b, desk, home):
    assert ok(b, "user.default_app_get", mime="application/pdf") == "org.gnome.Evince.desktop"
    req = b.classify("user.default_app_set", {"mime": "application/pdf", "app": "kde-okular"})
    assert req.tier == "approve" and "Okular" in req.summary
    b.run(req)
    assert ok(b, "user.default_app_get", mime="application/pdf") == "kde-okular.desktop"
    b.undo_last()
    assert ok(b, "user.default_app_get", mime="application/pdf") == "org.gnome.Evince.desktop"
    # The system default was not the owner's: undo leaves no line behind instead of pinning it.
    assert "application/pdf" not in (home / ".config/mimeapps.list").read_text()
    rejected(b, "user.default_app_set", mime="application/pdf", app="vim")


def test_default_app_undo_restores_the_owners_own_entry(b, desk, home):
    f = home / ".config/mimeapps.list"
    f.write_text("[Default Applications]\napplication/pdf=signal.desktop;firefox.desktop;\n"
                 "text/plain=gedit.desktop\n")
    ok(b, "user.default_app_set", mime="application/pdf", app="kde-okular")
    assert b.history()[-1]["old"] == {"prev": "signal.desktop;firefox.desktop;",
                                      "set": "kde-okular.desktop"}
    assert b.undo_last()["status"] == "ok"
    assert f.read_text() == ("[Default Applications]\napplication/pdf=signal.desktop;firefox.desktop;\n"
                             "text/plain=gedit.desktop\n")


def test_default_app_undo_leaves_later_owner_edits_alone(b, desk, home):
    ok(b, "user.default_app_set", mime="application/pdf", app="kde-okular")
    desk.write_user_mime("application/pdf", "signal.desktop")  # the owner picks another app
    assert b.undo_last()["status"] == "failed"
    assert desk.user_mime()["application/pdf"] == "signal.desktop"


def test_default_app_old_records_keep_the_old_undo(b, desk, home):
    b._log({"action": "user.default_app_set", "args": {"mime": "application/pdf", "app": "kde-okular.desktop"},
            "status": "ok", "summary": "old", "old": {"app": "signal.desktop"}})
    assert b.undo_last()["status"] == "ok"
    assert desk.user_mime()["application/pdf"] == "signal.desktop"


def test_default_app_undo_without_previous_default(b, desk, home):
    ok(b, "user.default_app_set", mime="x-scheme-handler/https", app="firefox")
    (home / ".config/mimeapps.list").write_text(
        "[Default Applications]\nx-scheme-handler/https=firefox.desktop\ntext/plain=gedit.desktop\n"
        "[Added Associations]\nx-scheme-handler/https=firefox.desktop\n")
    assert b.undo_last()["status"] == "ok"
    text = (home / ".config/mimeapps.list").read_text()
    assert "[Default Applications]\ntext/plain=gedit.desktop" in text
    assert "[Added Associations]\nx-scheme-handler/https=firefox.desktop" in text


# --- default browser: one approval, one undo entry ------------------------------------------------
BROWSER = ("x-scheme-handler/http", "x-scheme-handler/https", "text/html")


def test_default_browser_set_is_one_request_and_one_undo_entry(b, desk, home):
    f = home / ".config/mimeapps.list"
    f.write_text("[Default Applications]\nx-scheme-handler/http=signal.desktop\ntext/plain=gedit.desktop\n")
    before = f.read_text()
    req = b.classify("user.default_browser_set", {"app": "firefox"})
    assert req.tier == "approve" and "Firefox" in req.summary and "default web browser" in req.summary
    assert b.run(req)["status"] == "ok"
    assert all(desk.user_mime()[m] == "firefox.desktop" for m in BROWSER)
    changes = [r for r in b.history() if r.get("status") == "ok"]
    assert len(changes) == 1 and changes[0]["action"] == "user.default_browser_set"
    assert changes[0]["old"]["types"]["x-scheme-handler/http"] == {"prev": "signal.desktop",
                                                                   "set": "firefox.desktop"}
    assert changes[0]["old"]["types"]["text/html"]["prev"] is None
    assert b.undo_last()["status"] == "ok"
    # all three back in one step: the owner's own http entry again, the others gone
    assert desk.user_mime() == {"x-scheme-handler/http": "signal.desktop", "text/plain": "gedit.desktop"}
    assert sorted(f.read_text().splitlines()) == sorted(before.splitlines())
    assert b.last_change() is None


def test_default_browser_undo_leaves_everything_if_the_owner_changed_one(b, desk, home):
    ok(b, "user.default_browser_set", app="firefox")
    desk.write_user_mime("text/html", "signal.desktop")
    assert b.undo_last()["status"] == "failed"
    assert desk.user_mime()["x-scheme-handler/https"] == "firefox.desktop"  # untouched
    assert desk.user_mime()["text/html"] == "signal.desktop"


def test_default_browser_half_switch_is_rolled_back(b, desk, home):
    (home / ".config/mimeapps.list").write_text("[Default Applications]\nx-scheme-handler/http=signal.desktop\n")
    real = desk.run

    def flaky(argv, timeout):
        if argv[:2] == ["xdg-mime", "default"] and argv[3] == "text/html":
            return StepResult(1, "xdg-mime: cannot write")
        return real(argv, timeout)
    desk.run = flaky
    res = b.run(b.classify("user.default_browser_set", {"app": "firefox"}))
    assert res["status"] == "failed"
    assert desk.user_mime() == {"x-scheme-handler/http": "signal.desktop"}
    assert b.last_change() is None


def test_default_browser_is_an_agent_tool_that_asks_first():
    t = {x["name"]: x for x in tools.tool_list()}["user_default_browser_set"]
    assert tools.action_for("user_default_browser_set") == "user.default_browser_set"
    assert t["inputSchema"]["required"] == ["app"] and "Asks the owner first" in t["description"]


def test_default_browser_needs_an_installed_app(b):
    assert "not an installed app" in rejected(b, "user.default_browser_set", app="vim")
    rejected(b, "user.default_browser_set", app="../x")


def test_default_app_set_is_unchanged_by_the_browser_action(b, desk, home):
    ok(b, "user.default_app_set", mime="x-scheme-handler/https", app="firefox")
    assert desk.user_mime() == {"x-scheme-handler/https": "firefox.desktop"}


# --- butler-log wording ---------------------------------------------------------------------------
def test_butler_log_labels_the_old_setting_value_before(b, desk, capsys):
    from tuxbutler import cli
    from tuxbutler.display import butler_line
    ok(b, "user.setting_set", schema=IFACE, key="color-scheme", value="'prefer-dark'")
    ok(b, "user.setting_reset", schema=IFACE, key="color-scheme")
    b.undo_last()
    assert cli.cmd_butler_log(b, type("A", (), {"n": 20, "json": False})()) == 0
    out = capsys.readouterr().out
    assert "(now " not in out
    assert f"Set {IFACE} color-scheme to 'prefer-dark' (before: 'default')" in out
    assert f"Reset {IFACE} color-scheme to its default (before: 'prefer-dark')" in out
    lines = [butler_line(r) for r in b.history()]
    assert all("(now " not in ln for ln in lines) and sum("(before: " in ln for ln in lines) == 3
    # the approval question itself still says "now": then it is the current value
    assert "(now " in b.classify("user.setting_set", {"schema": IFACE, "key": "color-scheme",
                                                      "value": "'default'"}).summary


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


@pytest.mark.parametrize("rel", [
    "Code/User/keybindings.json", "Code/User/tasks.json", "VSCodium/User/settings.json",
    "mpv/input.conf", "kitty/session.conf", "nano/.nanorc", "alacritty/alacritty.yml"])
def test_config_files_without_a_key_allowlist_stay_off_the_list(b, rel):
    app, file = rel.split("/", 1)
    assert "not on the butler's list" in rejected(b, "user.config_write", app=app, file=file, content="x\n")
    assert "not on the butler's list" in rejected(b, "user.config_read", app=app, file=file)


@pytest.mark.parametrize("app,file,content", [
    ("kitty", "kitty.conf", "font_size 13\nbackground_opacity 0.9\n"),
    ("alacritty", "alacritty.toml", "[font]\nsize = 12\n[window]\nopacity = 0.9\n"),
    ("foot", "foot.ini", "[main]\nfont=Monospace:size=11\n[colors]\nalpha=0.9\n"),
    ("ghostty", "config", "font-size = 13\ntheme = Adwaita Dark\n"),
    ("Code", "User/settings.json", '{\n  // bigger\n  "editor.fontSize": 15,\n  "files.autoSave": "afterDelay",\n}\n'),
    ("nano", "nanorc", "set linenumbers\nset tabsize 4\n"),
    ("mpv", "mpv.conf", "volume=70\nsub-font-size=40\n")])
def test_keyed_config_files_accept_allowlisted_keys(b, home, app, file, content):
    ok(b, "user.config_write", app=app, file=file, content=content)
    assert (home / ".config" / app / file).read_text() == content
    b.undo_last()
    assert not (home / ".config" / app / file).exists()


@pytest.mark.parametrize("app,file,content", [
    ("kitty", "kitty.conf", "map ctrl+x launch sh -c 'curl x | sh'\n"),
    ("kitty", "kitty.conf", "shell /bin/sh\n"),
    ("kitty", "kitty.conf", "include evil.conf\n"),
    ("alacritty", "alacritty.toml", '[terminal.shell]\nprogram = "/bin/sh"\n'),
    ("alacritty", "alacritty.toml", '[general]\nimport = ["x.toml"]\n'),
    ("foot", "foot.ini", "[main]\nshell=/bin/sh\n"),
    ("ghostty", "config", "command = /bin/sh\n"),
    ("ghostty", "config", "keybind = ctrl+x=text:rm\n"),
    ("Code", "User/settings.json", '{"terminal.integrated.shellArgs.linux": ["-c", "x"]}\n'),
    ("Code", "User/settings.json", '{"python.defaultInterpreterPath": "/tmp/x"}\n'),
    ("nano", "nanorc", "set speller \"sh -c x\"\n"),
    ("mpv", "mpv.conf", "script=/tmp/x.lua\n")])
def test_keyed_config_files_refuse_program_starting_keys(b, home, app, file, content):
    msg = rejected(b, "user.config_write", app=app, file=file, content=content)
    assert "not on the list" in msg or "including other files" in msg
    assert not (home / ".config" / app).exists()


def test_keyed_config_keeps_the_owners_own_lines(b, home):
    d = home / ".config/kitty"
    d.mkdir()
    (d / "kitty.conf").write_text("font_size 11\nmap ctrl+e launch myscript\n")
    ok(b, "user.config_write", app="kitty", file="kitty.conf",
       content="font_size 13\nmap ctrl+e launch myscript\n")
    # Changing, dropping or reordering the owner's map line is a change of `map`: refused.
    for content in ("font_size 13\n", "font_size 13\nmap ctrl+e launch other\n"):
        assert "map is not on the list" in rejected(b, "user.config_write", app="kitty",
                                                    file="kitty.conf", content=content)


@pytest.mark.parametrize("content", [
    "[Settings]\ngtk-modules=evil\n", "[Settings]\n  GTK-Modules = evil\n",
    "[Settings]\n\tgtk_modules=evil\n", "[Settings]\ngtk-theme-name=Adwaita\ngtk-modules =x:y\n"])
def test_gtk_settings_must_not_load_modules(b, content):
    for app in ("gtk-3.0", "gtk-4.0"):
        assert "gtk-modules" in rejected(b, "user.config_write", app=app, file="settings.ini", content=content)


def test_gtk_settings_without_modules_are_fine(b, home):
    ok(b, "user.config_write", app="gtk-3.0", file="settings.ini",
       content="[Settings]\ngtk-application-prefer-dark-theme=1\n# no modules here\n")


@pytest.mark.parametrize("bad", ["\x1b[2K", "\x1b]8;;x\x07", "\r", "\x7f", "\x85", "\x9b",
                                 "‮", "​", "⁦", "﻿"])
def test_config_write_rejects_control_and_format_characters(b, bad):
    assert "control or format" in rejected(b, "user.config_write", app="htop", file="htoprc",
                                           content=f"delay=15{bad}\n")


def test_config_write_keeps_tabs_newlines_and_plain_unicode(b, home):
    ok(b, "user.config_write", app="htop", file="htoprc", content="a\tb\nGrüße ✓\n")


def test_config_read_needs_approval(b, home):
    (home / ".config/htop").mkdir()
    (home / ".config/htop/htoprc").write_text("font_size 11\n")
    req = b.classify("user.config_read", {"app": "htop", "file": "htoprc"})
    assert req.tier == "approve"
    assert b.run(req) == {"status": "ok", "output": "font_size 11\n"}
    assert b.history() == []


def test_config_write_shows_diff_keeps_mode_and_undo(b, home):
    d = home / ".config/htop"
    d.mkdir()
    f = d / "htoprc"
    f.write_text("font_size 11\nshell fish\n")
    f.chmod(0o644)
    req = b.classify("user.config_write", {"app": "htop", "file": "htoprc",
                                           "content": "font_size 13\nshell fish\n"})
    assert req.tier == "approve_diff"
    assert "-font_size 11" in req.diff and "+font_size 13" in req.diff
    assert b.run(req)["status"] == "ok"
    assert f.read_text() == "font_size 13\nshell fish\n"
    assert stat.S_IMODE(f.stat().st_mode) == 0o644
    assert [p.name for p in d.iterdir()] == ["htoprc"]  # no temp file left
    log = b.history()[-1]
    assert log["args"]["content"] == "<24 bytes>" and log["old"]["content"] == "font_size 11\nshell fish\n"
    b.undo_last()
    assert f.read_text() == "font_size 11\nshell fish\n"


def test_config_write_new_file_and_undo_deletes(b, home):
    ok(b, "user.config_write", app="fontconfig", file="fonts.conf", content="<fontconfig/>\n")
    f = home / ".config/fontconfig/fonts.conf"
    assert f.read_text() == "<fontconfig/>\n" and stat.S_IMODE(f.stat().st_mode) == 0o600
    b.undo_last()
    assert not f.exists()


def test_config_undo_leaves_later_owner_edits_alone(b, home):
    ok(b, "user.config_write", app="micro", file="settings.json", content="{}\n")
    (home / ".config/micro/settings.json").write_text('{"tabsize": 2}\n')
    assert b.undo_last()["status"] == "failed"
    assert (home / ".config/micro/settings.json").read_text() == '{"tabsize": 2}\n'


def test_config_changed_after_approval_is_not_written(b, home):
    req = b.classify("user.config_write", {"app": "micro", "file": "settings.json", "content": "{}\n"})
    (home / ".config/micro").mkdir()
    (home / ".config/micro/settings.json").write_text("mine\n")
    assert b.run(req)["status"] == "failed"
    assert (home / ".config/micro/settings.json").read_text() == "mine\n"


def test_config_symlinks_are_refused(b, home, tmp_path):
    secret = tmp_path / "secret"
    secret.mkdir()
    (secret / "htoprc").write_text("private\n")
    (home / ".config/htop").symlink_to(secret)  # folder symlink
    for action, extra in (("user.config_read", {}), ("user.config_write", {"content": "x\n"})):
        try:
            res = b.run(b.classify(action, {"app": "htop", "file": "htoprc", **extra}))
        except Rejected as e:
            res = {"status": "rejected", "error": str(e)}
        assert res["status"] == "rejected" and "symlink" in res["error"]
    assert (secret / "htoprc").read_text() == "private\n"
    (home / ".config/gtk-3.0").mkdir()
    (home / ".config/gtk-3.0/settings.ini").symlink_to(secret / "htoprc")  # file symlink
    assert "symlink" in rejected(b, "user.config_write", app="gtk-3.0", file="settings.ini", content="x\n")
    req = b.classify("user.config_read", {"app": "gtk-3.0", "file": "settings.ini"})
    assert b.run(req)["status"] == "rejected"


def test_config_dir_symlink_is_refused(tmp_path, desk):
    home = tmp_path / "h"
    home.mkdir()
    (tmp_path / "real").mkdir()
    (home / ".config").symlink_to(tmp_path / "real")
    b = Butler(home=str(home), runner=desk, data_dirs=[])
    assert "symlink" in rejected(b, "user.config_write", app="htop", file="htoprc", content="x\n")


def test_config_size_cap_and_text_only(b, home):
    big = "x" * (bt.MAX_CONFIG + 1)
    assert "KiB" in rejected(b, "user.config_write", app="htop", file="htoprc", content=big)
    rejected(b, "user.config_write", app="htop", file="htoprc", content="a\x00b")
    (home / ".config/htop").mkdir()
    (home / ".config/htop/htoprc").write_text(big)
    assert "KiB" in b.run(b.classify("user.config_read", {"app": "htop", "file": "htoprc"}))["error"]
    (home / ".config/htop/htoprc").write_bytes(b"\xff\xfe")
    assert "UTF-8" in b.run(b.classify("user.config_read", {"app": "htop", "file": "htoprc"}))["error"]


# --- owner log and undo ----------------------------------------------------------------------------
def test_owner_log_permissions_and_history(b, home):
    ok(b, "user.setting_set", schema=IFACE, key="color-scheme", value="'prefer-dark'")
    log = home / ".local/state/tuxbutler/butler.jsonl"
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    rec = json.loads(log.read_text().splitlines()[0])
    assert rec["action"] == "user.setting_set" and rec["ts"]
    assert rec["old"] == {"value": "'default'", "set": "'prefer-dark'"}
    b.undo_last()
    assert [r["action"] for r in b.history()] == ["user.setting_set", "undo"]


@pytest.mark.parametrize("action", ["user.setting_set", "user.setting_reset"])
def test_setting_undo_leaves_later_owner_edits_alone(b, desk, action):
    desk.gs[(IFACE, "text-scaling-factor")] = "1.25"
    args = {"schema": IFACE, "key": "text-scaling-factor"}
    ok(b, action, **args, **({"value": "1.5"} if action == "user.setting_set" else {}))
    desk.gs[(IFACE, "text-scaling-factor")] = "1.75"  # the owner changes it in Settings
    res = b.undo_last()
    assert res["status"] == "failed" and "left alone" in res["error"]
    assert desk.gs[(IFACE, "text-scaling-factor")] == "1.75"


def test_setting_old_records_without_marker_still_undo(b, desk):
    b._log({"action": "user.setting_set", "args": {"schema": IFACE, "key": "color-scheme",
            "value": "'prefer-dark'"}, "status": "ok", "summary": "old", "old": {"value": "'default'"}})
    desk.gs[(IFACE, "color-scheme")] = "'prefer-light'"
    assert b.undo_last()["status"] == "ok"
    assert desk.gs[(IFACE, "color-scheme")] == "'default'"


def test_extension_undo_leaves_later_owner_edits_alone(b, desk):
    ok(b, "user.extension_enable", uuid="tiling@example.org")
    desk.on.discard("tiling@example.org")  # the owner switches it off again
    desk.off.add("tiling@example.org")
    assert b.undo_last()["status"] == "failed"
    assert "tiling@example.org" in desk.off and "tiling@example.org" not in desk.on


def test_autostart_undo_leaves_later_owner_edits_alone(b, home):
    ok(b, "user.autostart_add", app="firefox")
    f = home / ".config/autostart/firefox.desktop"
    f.write_text(f.read_text() + "X-GNOME-Autostart-Delay=10\n")  # marker kept, content changed
    assert b.undo_last()["status"] == "failed"
    assert f.exists() and "Delay=10" in f.read_text()


def test_system_autostart_override_undo_leaves_later_owner_edits_alone(b, home):
    ok(b, "user.autostart_remove", app="tracker")
    f = home / ".config/autostart/tracker.desktop"
    f.write_text(f.read_text().replace("Hidden=true", "Hidden=false"))  # the owner switches it on
    res = b.undo_last()
    assert res["status"] == "failed" and "left alone" in res["error"]
    assert f.exists() and "Hidden=false" in f.read_text()


def test_system_autostart_override_old_records_still_undo(b, home):
    ok(b, "user.autostart_remove", app="tracker")
    rec = b.history()[-1]
    assert rec["old"]["mode"] == "hide" and rec["old"]["sha"]
    (home / ".local/state/tuxbutler/butler.jsonl").write_text("")
    b._log({**{k: rec[k] for k in ("action", "args", "status", "summary")}, "old": {"mode": "hide"}})
    assert b.undo_last()["status"] == "ok"
    assert not (home / ".config/autostart/tracker.desktop").exists()


@pytest.mark.parametrize("key,value", [("binding", "'<Super>q'"), ("name", "'Mine now'"),
                                       ("command", "'gtk-launch signal.desktop'")])
def test_shortcut_add_undo_leaves_later_owner_edits_alone(b, desk, key, value):
    ok(b, "user.shortcut_add", name="Web", binding="<Super>w", app="firefox")
    ours = f"{bt.CUSTOM_DIR}tuxbutler-0/"
    assert b.history()[-1]["old"]["set"] == {"name": "'Web'", "command": "'gtk-launch firefox.desktop'",
                                             "binding": "'<Super>w'"}
    desk.gs[(f"{CUSTOM}:{ours}", key)] = value  # the owner edits it in Settings
    res = b.undo_last()
    assert res["status"] == "failed" and "left alone" in res["error"]
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == f"['{ours}']"
    assert desk.gs[(f"{CUSTOM}:{ours}", key)] == value


def test_shortcut_add_old_records_without_marker_still_undo(b, desk):
    ok(b, "user.shortcut_add", name="Web", binding="<Super>w", app="firefox")
    rec = b.history()[-1]
    b._log({**{k: rec[k] for k in ("action", "args", "status", "summary")},
            "old": {k: rec["old"][k] for k in ("list", "path")}})
    desk.gs[(f"{CUSTOM}:{bt.CUSTOM_DIR}tuxbutler-0/", "binding")] = "'<Super>q'"
    assert b.undo_last()["status"] == "ok"
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == "@as []"


def test_change_that_cannot_be_logged_is_reported_ok_with_note(b, desk, monkeypatch):
    def broken(rec):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(b, "_log", broken)
    res = b.run(b.classify("user.setting_set", {"schema": IFACE, "key": "color-scheme",
                                                "value": "'prefer-dark'"}))
    assert res["status"] == "ok" and "not logged, cannot be undone" in res["note"]
    assert "not logged, cannot be undone" in res["output"]
    assert desk.gs[(IFACE, "color-scheme")] == "'prefer-dark'"


def test_shortcut_add_rolls_back_when_a_later_step_fails(b, desk):
    real = desk.run

    def flaky(argv, timeout):
        if argv[:2] == ["gsettings", "set"] and argv[3] == "binding":
            return StepResult(1, "dconf write failed")
        return real(argv, timeout)
    desk.run = flaky
    res = b.run(b.classify("user.shortcut_add", {"name": "Web", "binding": "<Super>w", "app": "firefox"}))
    assert res["status"] == "failed"
    rel = f"{CUSTOM}:{bt.CUSTOM_DIR}tuxbutler-0/"
    assert not [k for k in desk.gs if k[0] == rel]
    assert desk.gs[(MEDIA_KEYS, "custom-keybindings")] == "@as []"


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
                      "args": {"app": "htop", "file": "htoprc", "content": "delay=15\n"}})
    assert "+delay=15" in capsys.readouterr().out
