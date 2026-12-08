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
    ("svc.stop", "tuxbutler-brokerd", NEVER),
    ("svc.stop", "auditd", NEVER),
    ("svc.disable", "apparmor", NEVER),
    ("svc.stop", "user@1000", NEVER),
    ("svc.restart", "NetworkManager", CONFIRM),
    ("svc.stop", "NetworkManager", NEVER),
    ("svc.restart", "gdm3", CONFIRM),
])
def test_service_tiers(action, unit, tier):
    a = ACTIONS[action]
    assert a.tier_for(a.validate({"unit": unit})) == tier


def test_service_alias_cannot_bypass_protection(monkeypatch):
    monkeypatch.setattr(actions, "unit_aliases", lambda u: {u, "display-manager.service"})
    a = ACTIONS["svc.stop"]
    assert a.tier_for(a.validate({"unit": "some-alias"})) == NEVER


def test_every_action_has_a_valid_tier():
    for a in ACTIONS.values():
        if not callable(a.tier):
            assert a.tier in ("read", "change", "confirm")


def test_journal_filter_drops_owner_entries():
    raw = "\n".join([
        '{"_UID":"0","MESSAGE":"system ok","__REALTIME_TIMESTAMP":"1765000000000000","_SYSTEMD_UNIT":"cups.service"}',
        '{"_UID":"1000","MESSAGE":"anna opened secret.pdf","__REALTIME_TIMESTAMP":"1765000000000000"}',
        '{"_UID":"65534","MESSAGE":"nobody ok","__REALTIME_TIMESTAMP":"1765000000000000"}',
        '{"MESSAGE":"kernel ok","__REALTIME_TIMESTAMP":"1765000000000000","SYSLOG_IDENTIFIER":"kernel"}',
        '{"_UID":"0","MESSAGE":[1,2,3]}',
        "$ journalctl --system",
    ])
    out = actions.journal_filter(raw)
    assert "system ok" in out and "nobody ok" in out and "kernel ok" in out
    assert "anna" not in out and "secret" not in out


def test_df_filter_drops_data_mounts():
    raw = "$ df\nMounted on Type Size\n/ ext4 100G\n/boot/efi vfat 1G\n/media/anna/USB vfat 32G\n/home ext4 1T"
    out = actions.drop_data_mounts(raw)
    assert "/boot/efi" in out and "/media" not in out and "/home" not in out
