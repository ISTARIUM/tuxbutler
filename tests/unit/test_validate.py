import pytest

from tuxbutler import actions, validate as v
from tuxbutler.actions import ACTIONS, CHANGE, CONFIRM, NEVER
from tuxbutler.validate import ValidationError

SHELLISH = ["vim; rm -rf /", "vim && id", "$(id)", "`id`", "vim|sh", "-o", "--help",
            "../../etc/passwd", "vim\n", "vim\x00", " vim", "a" * 300, "", None, 1, ["vim"]]


@pytest.mark.parametrize("bad", SHELLISH)
@pytest.mark.parametrize("check", [v.APT_PACKAGE, v.FLATPAK_APP, v.SNAP_NAME, v.PACKAGE_ANY,
                                   v.SEARCH_QUERY, v.HOSTNAME, v.PPA, v.unit_name])
def test_shell_strings_and_options_rejected(check, bad):
    with pytest.raises(ValidationError):
        check(bad)


@pytest.mark.parametrize("check,good", [
    (v.APT_PACKAGE, "libreoffice"), (v.APT_PACKAGE, "g++"), (v.APT_PACKAGE, "python3.12"),
    (v.FLATPAK_APP, "org.mozilla.firefox"), (v.FLATPAK_APP, "im.riot.Riot"),
    (v.FLATPAK_APP, "com.bitwarden.desktop"), (v.SNAP_NAME, "thunderbird"),
    (v.SEARCH_QUERY, "photo editor"), (v.PPA, "ppa:graphics-drivers/ppa"),
    (v.HOSTNAME, "family-pc"),
])
def test_valid_values(check, good):
    assert check(good) == good


def test_unit_name_defaults_to_service():
    assert v.unit_name("cups") == "cups.service"
    assert v.unit_name("fstrim.timer") == "fstrim.timer"
    with pytest.raises(ValidationError):
        v.unit_name("graphical.target")


def test_timezone():
    assert v.timezone("Europe/Berlin") == "Europe/Berlin"
    for bad in ["Europe/../../etc/passwd", "Mars/Olympus", "/etc/localtime"]:
        with pytest.raises(ValidationError):
            v.timezone(bad)


@pytest.mark.parametrize("path,data", [
    ("/home/anna/x", True), ("/home", True), ("//home/anna", True), ("/etc/../home/a", True),
    ("/root/.ssh", True), ("/media/anna/USB", True), ("/run/user/1000/bus", True),
    ("/mnt", True), ("/etc/hosts", False), ("/homeless", False), ("/var/lib/x", False),
])
def test_is_data_path(path, data):
    assert v.is_data_path(path) is data


def test_unknown_and_missing_args():
    with pytest.raises(ValidationError, match="unknown"):
        ACTIONS["pkg.search"].validate({"query": "gimp", "extra": 1})
    with pytest.raises(ValidationError, match="missing"):
        ACTIONS["pkg.install"].validate({"source": "apt"})
    with pytest.raises(ValidationError):
        ACTIONS["pkg.install"].validate(["gimp"])


def test_name_must_fit_source():
    with pytest.raises(ValidationError):
        ACTIONS["pkg.install"].validate({"name": "gimp", "source": "flatpak"})
    a = ACTIONS["pkg.install"].validate({"name": "org.gimp.GIMP", "source": "flatpak"})
    assert ACTIONS["pkg.install"].build(a)[0].argv == (
        "flatpak", "--system", "install", "-y", "--noninteractive", "flathub", "org.gimp.GIMP")


def test_apt_install_refreshes_index_first():
    a = ACTIONS["pkg.install"].validate({"name": "vlc", "source": "apt"})
    steps = [s.argv for s in ACTIONS["pkg.install"].build(a)]
    assert steps[0][:2] == ("apt-get", "update")
    assert steps[1][-2:] == ("install", "vlc")


@pytest.mark.parametrize("action,unit,tier", [
    ("svc.restart", "cups", CHANGE),
    ("svc.stop", "bluetooth", CHANGE),
    ("svc.stop", "tuxbutler-brokerd", NEVER),
    ("svc.stop", "auditd", NEVER),
    ("svc.disable", "apparmor", NEVER),
    ("svc.stop", "user@1000", NEVER),
    ("svc.restart", "NetworkManager", CONFIRM),
    ("svc.stop", "NetworkManager", NEVER),
    ("svc.restart", "gdm", CONFIRM),
    ("svc.stop", "ufw", CONFIRM),
    ("svc.start", "ufw", CHANGE),
    ("svc.enable", "ssh", CONFIRM),
    # review 2026-12-10: everything not on the allowlist is never
    ("svc.start", "systemd-reboot", NEVER),
    ("svc.start", "systemd-poweroff", NEVER),
    ("svc.start", "systemd-kexec", NEVER),
    ("svc.start", "debug-shell", NEVER),
    ("svc.enable", "debug-shell", NEVER),
    ("svc.start", "emergency", NEVER),
    ("svc.start", "rescue", NEVER),
    ("svc.start", "systemd-fsck@dev-sda3", NEVER),
    ("svc.stop", "systemd-user-sessions", NEVER),
    ("svc.stop", "dbus.socket", NEVER),
    ("svc.stop", "systemd-journald.socket", NEVER),
    ("svc.start", "getty@tty9", NEVER),
])
def test_service_tiers(action, unit, tier):
    a = ACTIONS[action]
    assert a.tier_for(a.validate({"unit": unit})) == tier


def test_service_alias_resolves_to_canonical_id(system):
    system.unit_ids = {"gdm3.service": "gdm.service", "display-manager.service": "gdm.service"}
    for alias in ("gdm3", "display-manager"):
        assert ACTIONS["svc.stop"].tier_for(ACTIONS["svc.stop"].validate({"unit": alias})) == NEVER
        clean = ACTIONS["svc.restart"].validate({"unit": alias})
        assert clean["unit"] == "gdm.service" and ACTIONS["svc.restart"].tier_for(clean) == CONFIRM


def test_alias_of_unlisted_unit_cannot_borrow_a_listed_name(system):
    system.unit_ids = {"cups.service": "debug-shell.service"}  # whatever the name, the id decides
    a = ACTIONS["svc.start"]
    assert a.tier_for(a.validate({"unit": "cups"})) == NEVER


def test_service_allowlist_has_no_templates_or_protected_units():
    for unit, verbs in actions.SERVICE_POLICY.items():
        assert "@" not in unit and not unit.startswith("tuxbutler")
        assert unit.endswith((".service", ".timer"))
        assert set(verbs) <= {"start", "stop", "restart", "enable", "disable"}
        assert set(verbs.values()) <= {CHANGE, CONFIRM}


def test_svc_status_shows_no_process_tree():
    argv = ACTIONS["svc.status"].build(ACTIONS["svc.status"].validate({"unit": "user@1000"}))[0].argv
    assert argv[:2] == ("systemctl", "show") and "status" not in argv
    assert "--property=" in argv[2] and "ControlGroup" not in argv[2]


def test_every_action_has_a_valid_tier():
    for a in ACTIONS.values():
        if not callable(a.tier):
            assert a.tier in ("read", "change", "confirm", "elevated")


# --- packages: exact names, side effects, protected packages ------------------------

@pytest.mark.parametrize("name", ["gnome-shell.", "vlc-", "vlc+", "gimp.*", "vl"])
def test_apt_name_must_exist_exactly(name):
    with pytest.raises(ValidationError):
        ACTIONS["pkg.install"].validate({"name": name, "source": "apt"})
    with pytest.raises(ValidationError):
        ACTIONS["pkg.remove"].validate({"name": name, "source": "apt"})


def test_apt_install_never_removes_on_the_side():
    a = ACTIONS["pkg.install"].validate({"name": "g++", "source": "apt"})
    install = [s.argv for s in ACTIONS["pkg.install"].build(a)][1]
    assert "--no-remove" in install and install[-2:] == ("install", "g++")
    up = [s.argv for s in ACTIONS["pkg.upgrade_all"].build({})][1]
    assert "--no-remove" in up


def test_apt_remove_alone_is_change():
    a = ACTIONS["pkg.remove"]
    clean = a.validate({"name": "vlc", "source": "apt"})
    assert clean["removes"] == ["vlc"] and a.tier_for(clean) == CHANGE


def test_apt_remove_with_dependents_needs_confirm(system):
    system.removal = {"vlc": ["vlc-plugin-base"]}
    a = ACTIONS["pkg.remove"]
    clean = a.validate({"name": "vlc", "source": "apt"})
    assert clean["removes"] == ["vlc", "vlc-plugin-base"] and a.tier_for(clean) == CONFIRM


@pytest.mark.parametrize("action,name", [("pkg.remove", "auditd"), ("pkg.purge", "auditd")])
def test_protected_package_is_never(action, name):
    args = {"name": name, "source": "apt"} if action == "pkg.remove" else {"name": name}
    a = ACTIONS[action]
    assert a.tier_for(a.validate(args)) == NEVER


def test_removal_that_takes_a_protected_package_along_is_never(system):
    system.removal = {"libaudit1": ["auditd"]}
    a = ACTIONS["pkg.remove"]
    assert a.tier_for(a.validate({"name": "libaudit1", "source": "apt"})) == NEVER


def test_autoremove_lists_what_goes_and_spares_the_running_kernel(system, monkeypatch):
    a = ACTIONS["pkg.autoremove"]
    clean = a.validate({})
    assert clean["removes"] == ["linux-image-6.8.0-1-generic"] and a.tier_for(clean) == CONFIRM
    monkeypatch.setattr(actions.os, "uname", lambda: type("U", (), {"release": "6.8.0-1-generic"}))
    assert a.tier_for(a.validate({})) == NEVER


def test_protected_snap_is_never():
    a = ACTIONS["pkg.remove"]
    assert a.tier_for(a.validate({"name": "snapd", "source": "snap"})) == NEVER
    assert a.tier_for(a.validate({"name": "firefox", "source": "snap"})) == CHANGE


# --- logs and disks: nothing personal leaves the broker -----------------------------

def _entry(**fields):
    import json
    return json.dumps({"MESSAGE": "x", "__REALTIME_TIMESTAMP": "1765000000000000", **fields})


def test_journal_filter_drops_owner_entries():
    raw = "\n".join([
        '{"_UID":"0","MESSAGE":"system ok","__REALTIME_TIMESTAMP":"1765000000000000","_SYSTEMD_UNIT":"cups.service"}',
        '{"_UID":"1000","MESSAGE":"anna opened secret.pdf","__REALTIME_TIMESTAMP":"1765000000000000"}',
        '{"_UID":"65534","MESSAGE":"nobody ok","__REALTIME_TIMESTAMP":"1765000000000000"}',
        '{"MESSAGE":"kernel ok","__REALTIME_TIMESTAMP":"1765000000000000","SYSLOG_IDENTIFIER":"kernel"}',
        '{"_UID":"0","_AUDIT_LOGINUID":"4294967295","MESSAGE":"daemon ok","__REALTIME_TIMESTAMP":"1765000000000000"}',
        '{"_UID":"0","MESSAGE":[1,2,3]}',
        "$ journalctl --system",
    ])
    out = actions.journal_filter(raw)
    assert "system ok" in out and "nobody ok" in out and "kernel ok" in out and "daemon ok" in out
    assert "anna" not in out and "secret" not in out


@pytest.mark.parametrize("fields", [
    {"_UID": "0", "SYSLOG_IDENTIFIER": "CRON", "MESSAGE": "(anna) CMD (/home/anna/bin/backup)"},
    {"_UID": "0", "_AUDIT_LOGINUID": "1000", "MESSAGE": "job of anna"},
    {"_UID": "0", "_SYSTEMD_OWNER_UID": "1000", "MESSAGE": "session of anna"},
    {"_UID": "0", "OBJECT_UID": "1000", "MESSAGE": "about anna"},
    {"_UID": "0", "SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "anna : COMMAND=/usr/bin/less x"},
    {"_UID": "0", "_COMM": "pkexec", "MESSAGE": "anna ran something"},
    {"_UID": "0", "_SYSTEMD_USER_UNIT": "app.service", "MESSAGE": "anna app"},
    {"_UID": "x", "MESSAGE": "anna weird uid"},
])
def test_journal_filter_drops_personal_entries_logged_as_root(fields):
    assert "anna" not in actions.journal_filter(_entry(**fields))


def test_df_shows_system_mounts_only():
    raw = ("$ df\nMounted on Type Size\n/ ext4 100G\n/boot/efi vfat 1G\n/media/anna/USB vfat 32G\n"
           "/home ext4 1T\n/windows ntfs3 400G\n/data ext4 2T")
    out = actions.system_mounts_only(raw)
    assert "/boot/efi" in out and "Mounted on" in out
    for hidden in ("/media", "/home", "/windows", "/data"):
        assert hidden not in out


def test_clean_caches_leaves_journals_alone():
    argvs = [s.argv for s in ACTIONS["disk.clean_caches"].build({})]
    assert not [a for a in argvs if a[0] == "journalctl"]
