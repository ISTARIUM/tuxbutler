"""Recipes: loader rules, file safety, planning, the one-approval run, the CLI card."""

import asyncio
import base64
import hashlib
import os

import pytest
from conftest import AGENT, APPROVER_GID, OWNER, FakePolicy, FakeRunner, run

from tuxbutler import actions, cli, recipes
from tuxbutler.audit import AuditLog
from tuxbutler.broker import Broker
from tuxbutler.brokerd import start_servers
from tuxbutler.client import Client
from tuxbutler.executor import StepResult

def pgp_key(seed: bytes, version: int = 4, tag: int = 6) -> tuple[bytes, str]:
    """A v4 RSA public key packet (old format, two-byte length) and its fingerprint."""
    n = b"\xc1" + hashlib.sha256(seed).digest()
    body = (bytes([version]) + b"\x00\x00\x00\x01" + b"\x01" + (len(n) * 8 - 1).to_bytes(2, "big")
            + n + b"\x00\x11\x01\x00\x01")
    packet = bytes([0x80 | (tag << 2) | 1]) + len(body).to_bytes(2, "big") + body
    return packet, hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()


KEY, FPR = pgp_key(b"main")  # a real v4 key packet; fingerprints are computed, never faked
OTHER_KEY, OTHER = pgp_key(b"other")
START = 777

TEST_RECIPE = '''
titel = "Testrezept"
beschreibung = "Nur für Tests."

[optionen.quelle]
frage = "Neue Paketquelle"
werte = ["ja", "nein"]
standard = "ja"

[[schritt]]
id = "bestand"
typ = "pruefen"
titel = "Bestand"
pakete = ["vlc", "libreoffice"]

[[schritt]]
id = "office"
typ = "paket"
titel = "Office"
quelle = "apt"
name = "libreoffice"

[[schritt]]
id = "quelle"
typ = "apt_quelle"
titel = "Quelle"
wenn = { quelle = "ja" }
schluessel_url = "https://example.org/key.asc"
fingerabdruck = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
schluesselbund = "/usr/share/keyrings/test.gpg"
quelldatei = "/etc/apt/sources.list.d/test.sources"
vorrang = "neues-*"
inhalt = """
Types: deb
URIs: https://example.org/repo
Suites: stable
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/test.gpg
"""

[[schritt]]
id = "neu"
typ = "paket"
titel = "Paket aus der Quelle"
wenn = { quelle = "ja" }
quelle = "apt"
name = "neues-paket"

[[schritt]]
id = "conf"
typ = "datei"
titel = "Konfiguration"
pfad = "/etc/modprobe.d/test.conf"
modus = "0644"
inhalt = """
options v4l2loopback video_nr=10
"""

[[schritt]]
id = "tool"
typ = "datei"
titel = "Werkzeug"
pfad = "/usr/local/bin/werkzeug"
modus = "0755"
inhalt = """
#!/bin/sh
echo hallo
"""

[[schritt]]
id = "menue"
typ = "datei"
titel = "Menüeintrag"
pfad = "/usr/local/share/applications/werkzeug.desktop"
modus = "0644"
inhalt = """
[Desktop Entry]
Type=Application
Name=Werkzeug
Exec=/usr/local/bin/werkzeug
"""

[[schritt]]
id = "modul"
typ = "modul"
titel = "Modul"
name = "v4l2loopback"
pfad_da = "/dev/video10"
bei_fehler = "weiter"
mensch = "Modul signieren (MOK), das machst du selbst."

[[schritt]]
id = "gimp"
typ = "paket"
titel = "GIMP"
quelle = "flatpak"
name = "org.gimp.GIMP"

[[schritt]]
id = "auto"
typ = "nutzer"
titel = "Autostart"
aktion = "autostart"
app = "org.gimp.GIMP.desktop"

[[schritt]]
id = "tipp"
typ = "hinweis"
text = "Am Ende: fertig."
titel = "Tipp"
'''.replace("A" * 40, FPR)

ROOT_DIRS = ("etc/modprobe.d", "etc/modules-load.d", "etc/apt/sources.list.d", "etc/apt/keyrings",
             "etc/apt/preferences.d", "usr/local/bin", "usr/local/share", "usr/share/keyrings",
             "sys/module", "dev", "var/lib/flatpak/repo")
SOURCES = "/etc/apt/sources.list.d/test.sources"
PREF = "/etc/apt/preferences.d/tuxbutler-test.pref"
SOURCES_TEXT = ("Types: deb\nURIs: https://example.org/repo\nSuites: stable\nComponents: main\n"
                "Architectures: amd64\nSigned-By: /usr/share/keyrings/test.gpg\n")
PREF_TEXT = ("Package: *\nPin: origin example.org\nPin-Priority: 1\n\n"
             "Package: neues-*\nPin: origin example.org\nPin-Priority: 500\n")


def flatpak_config(host, url="https://dl.flathub.org/repo/", extra=""):
    with open(host.path(recipes.FLATPAK_REPO_CONFIG), "w") as f:
        f.write(f'[core]\nrepo_version=1\nmode=bare-split-xattrs\n\n[remote "flathub"]\n'
                f"url={url}\n{extra}")


class TestHost(recipes.Host):
    __test__ = False

    def __init__(self, base):
        super().__init__(root=str(base / "root"), state_dir=str(base / "state"), uid=os.getuid(),
                         gid=os.getgid(), settle=0)
        for d in ROOT_DIRS:
            os.makedirs(self.path(d), exist_ok=True)
        for dirpath, _dirs, _files in os.walk(self.root):
            os.chmod(dirpath, 0o755)
        self.served = KEY
        self.files = {}  # url -> bytes, else `served`
        self.downloads = []
        self.sb = False

    def download(self, url):
        self.downloads.append(url)
        return self.files.get(url, self.served)

    def secure_boot(self):
        return self.sb


class SystemRunner(FakeRunner):
    """Acts like the real tools on the fake system: installs land, modprobe loads."""

    def __init__(self, system, host):
        super().__init__()
        self.system, self.host, self.module_fails, self.fail_install = system, host, False, set()
        self.module_error = "modprobe: ERROR: could not insert 'v4l2loopback': Key was rejected by service"
        self.update_fails = False

    def run(self, argv, timeout):
        self.calls.append(argv)
        if argv[:2] == ("flatpak", "remote-add"):
            if "flatpak" not in self.system.installed:
                return StepResult(None, "flatpak: not installed")
            with open(argv[-1]) as f:
                self.repo_file = f.read()
            url = [l for l in self.repo_file.splitlines() if l.startswith("Url=")][0][4:]
            self.system.remotes.setdefault(argv[-2], url)
            flatpak_config(self.host, url, "gpg-verify=true\n")
            return StepResult(0, "")
        if argv[0] == "flatpak" and "install" in argv and "flathub" not in self.system.remotes:
            return StepResult(1, "error: No remote refs found for 'flathub'")
        if argv[:2] == ("apt-get", "update"):
            if self.update_fails:
                return StepResult(100, "E: The repository is not signed.")
            if self.host.exists(SOURCES):
                self.system.available.add("neues-paket")
        if "install" in argv:
            name = argv[-1]
            if name in self.fail_install:
                return StepResult(100, "E: failed")
            (self.system.flatpaks if argv[0] == "flatpak" else self.system.installed).add(name)
        if argv[0] == "modprobe":
            if self.module_fails:
                return StepResult(1, self.module_error)
            os.makedirs(self.host.path("/sys/module/v4l2loopback"), exist_ok=True)
            open(self.host.path("/dev/video10"), "w").close()
        return StepResult(0, "ok")


class FakeAuth:
    def __init__(self, ok=True):
        self.ok, self.calls = ok, []

    def check(self, pid, uid, start=None):
        self.calls.append((pid, uid, start))
        return (True, "authorized") if self.ok else (False, "pkcheck exit 2")


class FakeSnap:
    def __init__(self):
        self.taken = []

    def take(self, rid):
        self.taken.append(rid)
        return f"snap-{rid}"


@pytest.fixture
def host(tmp_path):
    return TestHost(tmp_path)


@pytest.fixture
def rdir(tmp_path):
    d = tmp_path / "rezepte"
    d.mkdir()
    (d / "test.toml").write_text(TEST_RECIPE, encoding="utf-8")
    return d


@pytest.fixture
def env(system, host, rdir, audit):
    class Env:
        pass
    e = Env()
    e.system, e.host, e.audit = system, host, audit
    e.runner = SystemRunner(system, host)
    e.auth = FakeAuth()
    e.snap = FakeSnap()
    e.broker = Broker(audit, FakePolicy(990, APPROVER_GID), runner=e.runner, authorizer=e.auth,
                      elevated_snapshotter=e.snap, recipe_host=host, recipe_dir=str(rdir))
    e.events = []

    async def emit(ev):
        e.events.append(ev)
    e.emit = emit

    def plan(options=None, peer=OWNER):
        return run(e.broker.recipe_plan(peer, "test", options or {}))
    e.plan = plan

    def go(plan_hash=None, options=None, peer=OWNER, start=START):
        if plan_hash is None:
            plan_hash = plan(options)["plan"]["plan_hash"]
        return run(e.broker.recipe_run(peer, "test", options or {}, plan_hash, start, e.emit))
    e.go = go
    return e


def states(plan):
    return {s["id"]: s["state"] for s in plan["steps"]}


def read(host, p):
    with open(host.path(p), "rb") as f:
        return f.read()


# --- the shipped recipes --------------------------------------------------------------------

def test_every_shipped_recipe_loads_and_keeps_the_hard_rules():
    names = [n for n, _ in recipes.available()]
    assert "obs-studio" in names
    for name in names:
        r = recipes.load(name)
        assert r.steps
        for s in r.steps:
            assert s["typ"] in recipes.STEP_TYPES
            if s["side"] == recipes.ROOT:
                assert s["typ"] in recipes.DONE_CHECKS and s["typ"] in recipes.RUNNERS
            if s["typ"] == "datei":
                recipes.check_file_target(s["pfad"])
                assert not actions.elevated_refused(s["inhalt"])
            if s["typ"] == "modul":
                assert s["name"] in recipes.MODULES
            if s["typ"] == "apt_quelle":
                assert s["schluessel_url"].startswith("https://")
                assert len(s["fingerabdruck"]) == 40


def test_every_root_step_type_has_a_done_check_and_a_runner():
    root = {t for t, (_v, side) in recipes.STEP_TYPES.items() if side == recipes.ROOT}
    assert root == set(recipes.DONE_CHECKS) == set(recipes.RUNNERS)


def test_obs_recipe_matches_the_decided_layout():
    r = recipes.load("obs-studio")
    assert [x["id"] for x in r.steps][:4] == ["bestand", "flatpak", "flathub", "obs"]
    fh = r.steps[2]
    assert fh["typ"] == "flatpak_quelle" and fh["repo_url"] == "https://dl.flathub.org/repo/"
    assert fh["datei_url"] == "https://dl.flathub.org/repo/flathub.flatpakrepo"
    assert fh["fingerabdruck"] == "6E5C05D979C76DAF93C081354184DD4D907A7CAE"
    assert (r.steps[1]["quelle"], r.steps[1]["name"]) == ("apt", "flatpak")
    assert not any("gnome-software" in x.get("name", "") for x in r.steps)
    assert r.options["edge"]["werte"] == ["apt-microsoft", "flathub", "nein"]
    assert r.options["edge"]["standard"] == "apt-microsoft"
    assert r.options["autostart_obs"]["standard"] == "fragen"
    s = {x["id"]: x for x in r.steps}
    src = s["edge-quelle"]
    assert src["schluessel_url"] == "https://packages.microsoft.com/keys/microsoft.asc"
    assert src["fingerabdruck"] == "BC528686B50D79E339D3721CEB3E94ADBE1229CF"
    assert src["schluesselbund"] == "/usr/share/keyrings/microsoft-edge.gpg"
    assert src["quelldatei"] == "/etc/apt/sources.list.d/microsoft-edge.sources"
    assert src["inhalt"] == ("Types: deb\nURIs: https://packages.microsoft.com/repos/edge-stable\n"
                             "Suites: stable\nComponents: main\nArchitectures: amd64\n"
                             "Signed-By: /usr/share/keyrings/microsoft-edge.gpg\n")
    assert src["praeferenz"] == "/etc/apt/preferences.d/tuxbutler-microsoft-edge.pref"
    assert src["praeferenz_inhalt"] == (
        "Package: *\nPin: origin packages.microsoft.com\nPin-Priority: 1\n\n"
        "Package: microsoft-edge-*\nPin: origin packages.microsoft.com\nPin-Priority: 500\n")
    # camera last among the root steps, after the sealing tool; its driver may fail
    ids = [x["id"] for x in r.steps]
    assert ids.index("siegel-menue") < ids.index("kamera-paket") < ids.index("kamera-optionen") \
        < ids.index("kamera-beim-start") < ids.index("kamera-laden") < ids.index("obs-autostart")
    assert ids.index("curl") < ids.index("kamera-paket") and ids.index("openssl") < ids.index("kamera-paket")
    assert s["kamera-paket"]["bei_fehler"] == "weiter"
    assert "update-secureboot-policy --enroll-key" in s["kamera-laden"]["mensch"]
    assert "Enroll MOK" in s["kamera-laden"]["mensch"]
    assert "abmelden" in s["abmelden"]["text"] and ids[-1] == "abmelden"
    assert s["kamera-optionen"]["inhalt"] == ('options v4l2loopback devices=1 video_nr=10 '
                                              'card_label="OBS Virtual Camera" exclusive_caps=1\n')
    assert s["kamera-beim-start"]["inhalt"] == "v4l2loopback\n"
    assert s["siegel"]["modus"] == "0755"
    assert s["siegel"]["inhalt"].startswith("#!/bin/sh\nset -eu\n")
    assert s["siegel"]["inhalt"].endswith("printf 'Enter zum Schliessen '; read x\n")
    assert "Exec=/usr/local/bin/siegel %f\n" in s["siegel-menue"]["inhalt"]
    assert s["kamera-laden"]["bei_fehler"] == "weiter" and s["kamera-laden"]["pfad_da"] == "/dev/video10"
    assert s["obs-autostart"]["side"] == recipes.OWNER
    assert [x["typ"] for x in r.steps][-1] == "hinweis"
    # Edge per option, never both
    for opt, on in (("apt-microsoft", {"edge-quelle", "edge"}), ("flathub", {"edge-flathub"}),
                    ("nein", set())):
        o = recipes.resolve_options(r, {"edge": opt})
        assert {x["id"] for x in r.steps if x["id"].startswith("edge") and recipes.applies(x, o)} == on


# --- loader rules ---------------------------------------------------------------------------

BASE = 'titel = "T"\n'


def one(step: str, extra: str = "") -> bytes:
    return (BASE + extra + "[[schritt]]\n" + step).encode()


GOOD_FILE = 'id = "f"\ntyp = "datei"\ntitel = "x"\npfad = "/etc/modprobe.d/a.conf"\nmodus = "0644"\ninhalt = "# a\\n"\n'


@pytest.mark.parametrize("data, why", [
    (one(GOOD_FILE + 'farbe = "rot"\n'), "unknown key"),
    (one('id = "x"\ntyp = "shell"\ntitel = "x"\n'), "unknown step type"),
    (one(GOOD_FILE.replace("/etc/modprobe.d/a.conf", "/etc/sudoers.d/a.conf")), "not allowed"),
    (one(GOOD_FILE.replace("/etc/modprobe.d/a.conf", "/etc/modprobe.d/../passwd")), "not allowed"),
    (one(GOOD_FILE.replace("/etc/modprobe.d/a.conf", "/etc/modprobe.d/x/a.conf")), "not allowed"),
    (one(GOOD_FILE.replace("/etc/modprobe.d/a.conf", "/usr/local/bin/a.sh")), "not allowed"),
    (one(GOOD_FILE.replace('"0644"', '"0777"')), "modus"),
    (one(GOOD_FILE.replace('"# a\\n"', '"install x /sbin/modprobe y\\n"')), "protected"),
    (one(GOOD_FILE.replace('"# a\\n"', '"a\\u202eb\\n"')), "invisible"),
    (one(GOOD_FILE.replace('"# a\\n"', '"a\\u001b[2J\\n"')), "control"),
    (one('id = "m"\ntyp = "modul"\ntitel = "x"\nname = "nvidia"\n'), "module not allowed"),
    (one('id = "p"\ntyp = "paket"\ntitel = "x"\nquelle = "apt"\nname = "-o=x"\n'), "invalid"),
    (one('id = "p"\ntyp = "paket"\ntitel = "x"\nquelle = "snap"\nname = "vlc"\n'), "quelle"),
    (one(GOOD_FILE.replace('id = "f"', 'id = "F/x"')), "step id"),
    (one(GOOD_FILE + 'wenn = { gibtsnicht = "x" }\n'), "unknown option"),
    (BASE.encode() + b'[[schritt]]\n' + GOOD_FILE.encode() + b'[[schritt]]\n' + GOOD_FILE.encode(),
     "duplicate"),
    (BASE.encode() + b'[[schritt]]\nid = "u"\ntyp = "nutzer"\ntitel = "x"\naktion = "autostart"\n'
     b'app = "a.desktop"\n[[schritt]]\n' + GOOD_FILE.encode(), "before owner"),
    (b'titel = "T"\nschritt = []\n', "1.."),
    (b'nicht toml', "TOML"),
])
def test_loader_refuses(data, why):
    with pytest.raises(recipes.RecipeError, match=why):
        recipes.parse("x", data)


APT_SOURCE = ('id = "q"\ntyp = "apt_quelle"\ntitel = "x"\nschluessel_url = "{url}"\n'
              'fingerabdruck = "{fpr}"\nschluesselbund = "{ring}"\n'
              'quelldatei = "{file}"\nvorrang = "{pin}"\ninhalt = """\n{line}"""\n')
LINE = ("Types: deb\nURIs: https://example.org/r\nSuites: stable\nComponents: main\n"
        "Signed-By: /usr/share/keyrings/x.gpg\n")


def source(url="https://example.org/k.asc", fpr=FPR, ring="/usr/share/keyrings/x.gpg", line=LINE,
           file="/etc/apt/sources.list.d/x.sources", pin="x-*"):
    return one(APT_SOURCE.format(url=url, fpr=fpr, ring=ring, line=line, file=file, pin=pin))


def test_apt_source_valid():
    r = recipes.parse("x", source())
    assert r.steps[0]["fingerabdruck"] == FPR


@pytest.mark.parametrize("kw, why", [
    ({"url": "http://example.org/k.asc"}, "key URL"),
    ({"fpr": "A" * 39}, "fingerprint"),
    ({"fpr": "a" * 40}, "fingerprint"),
    ({"ring": "/etc/apt/trusted.gpg.d/x.gpg"}, "keyring not allowed"),
    ({"line": LINE.replace("https://", "http://")}, "uris: value not allowed"),
    ({"line": LINE.replace("Signed-By: /usr/share/keyrings/x.gpg", "Trusted: yes")}, "deb822 lines"),
    ({"line": LINE + "Trusted: yes\n"}, "deb822 lines"),
    ({"line": LINE + "Enabled: no\n"}, "deb822 lines"),
    ({"line": LINE.replace("/usr/share/keyrings/x.gpg", "/usr/share/keyrings/y.gpg")}, "Signed-By"),
    ({"line": LINE.replace("Types: deb", "Types: deb-src")}, "types: value not allowed"),
    ({"line": LINE.replace("https://example.org/r", "https://a.org/r https://b.org/r")}, "exactly one"),
    ({"line": LINE + "Suites: other\n"}, "once"),
    ({"line": LINE.replace("Suites: stable\n", "")}, "once"),
    ({"line": LINE + "\n"}, "deb822 lines"),
    ({"line": "deb [signed-by=/usr/share/keyrings/x.gpg] https://example.org/r stable main\n"},
     "deb822 lines"),
    ({"file": "/etc/apt/sources.list.d/x.list"}, "sources file not allowed"),
    ({"pin": "*"}, "vorrang"),
    ({"pin": "a b"}, "vorrang"),
])
def test_apt_source_refused(kw, why):
    with pytest.raises(recipes.RecipeError, match=why):
        recipes.parse("x", source(**kw))


@pytest.mark.parametrize("name", ["../x", "Test", "", "a" * 41, None, "x/y"])
def test_recipe_name_is_checked(name, rdir):
    with pytest.raises(recipes.RecipeError, match="Rezeptname|kein Rezept"):
        recipes.load(name, str(rdir))


def test_only_the_recipe_directory_is_read(rdir, tmp_path):
    (tmp_path / "fremd.toml").write_text(TEST_RECIPE)
    os.symlink(tmp_path / "fremd.toml", rdir / "link.toml")
    with pytest.raises(recipes.RecipeError, match="not readable"):
        recipes.load("link", str(rdir))
    with pytest.raises(recipes.RecipeError, match="kein Rezept"):
        recipes.load("fremd", str(rdir))


def test_options_only_listed_values(rdir):
    r = recipes.load("test", str(rdir))
    assert recipes.resolve_options(r, {}) == {"quelle": "ja"}
    assert recipes.resolve_options(r, {"quelle": "nein"}) == {"quelle": "nein"}
    with pytest.raises(recipes.RecipeError, match="nicht möglich; möglich: ja, nein"):
        recipes.resolve_options(r, {"quelle": "vielleicht"})
    with pytest.raises(recipes.RecipeError, match="unbekannte Option: farbe"):
        recipes.resolve_options(r, {"farbe": "rot"})


def test_option_errors_are_german_like_the_plan(rdir):
    r = recipes.load("test", str(rdir))
    msgs = []
    for given in ({"quelle": "vielleicht"}, {"farbe": "rot", "zahl": "1"}, ["quelle=ja"]):
        with pytest.raises(recipes.RecipeError) as e:
            recipes.resolve_options(r, given)
        msgs.append(str(e.value))
    assert msgs[0] == "Option quelle: vielleicht ist nicht möglich; möglich: ja, nein"
    assert msgs[1] == "unbekannte Optionen: farbe, zahl (dieses Rezept kennt: quelle)"
    assert msgs[2] == "Optionen müssen als name=wert angegeben werden"
    for m in msgs:
        assert not any(w in m for w in ("must", "unknown", "option(s)"))


# --- helpers ----------------------------------------------------------------------------------

def test_dearmor_checks_the_checksum():
    raw = b"\x99\x00\x05hello-key"
    crc = base64.b64encode(recipes._crc24(raw).to_bytes(3, "big")).decode()
    armored = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: x\n\n"
               + base64.b64encode(raw).decode() + f"\n={crc}\n-----END PGP PUBLIC KEY BLOCK-----\n")
    assert recipes.dearmor(armored.encode()) == raw
    assert recipes.dearmor(raw) == raw
    with pytest.raises(recipes.RecipeError, match="checksum"):
        recipes.dearmor(armored.replace(f"={crc}", "=AAAA").encode())
    with pytest.raises(recipes.RecipeError, match="exactly one"):
        recipes.dearmor(b"<html>not a key</html>")


@pytest.mark.parametrize("data, want", [(b"\x06\x00\x00\x00\x01", True),
                                        (b"\x06\x00\x00\x00\x00", False), (None, None)])
def test_secure_boot_from_the_efi_variable(tmp_path, data, want):
    h = recipes.Host(root=str(tmp_path))
    if data is not None:
        p = h.path(recipes.SECURE_BOOT_VAR)
        os.makedirs(os.path.dirname(p))
        with open(p, "wb") as f:
            f.write(data)
    assert h.secure_boot() is want


# --- file safety ------------------------------------------------------------------------------

def test_write_is_atomic_with_fixed_mode(host):
    host.write("/usr/local/bin/x", b"#!/bin/sh\n", 0o755)
    st = os.stat(host.path("/usr/local/bin/x"))
    assert st.st_mode & 0o777 == 0o755 and st.st_uid == host.uid
    assert os.listdir(host.path("/usr/local/bin")) == ["x"]


def test_only_allowlisted_directories_are_created(host):
    host.write("/usr/local/share/applications/a.desktop", b"x\n", 0o644)
    assert os.stat(host.path("/usr/local/share/applications")).st_mode & 0o777 == 0o755
    os.rmdir(host.path("/etc/modules-load.d"))
    with pytest.raises(FileNotFoundError):
        host.write("/etc/modules-load.d/a.conf", b"x\n", 0o644)


def test_symlinked_directory_is_refused(host, tmp_path):
    os.rmdir(host.path("/usr/local/bin"))
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", host.path("/usr/local/bin"))
    with pytest.raises(recipes.FileRefused, match="not a real directory"):
        host.write("/usr/local/bin/x", b"x\n", 0o644)
    assert os.listdir(tmp_path / "elsewhere") == []


def test_world_writable_directory_is_refused(host):
    os.chmod(host.path("/etc/modprobe.d"), 0o777)
    with pytest.raises(recipes.FileRefused, match="owned by root alone"):
        host.read("/etc/modprobe.d/a.conf")


def test_symlink_target_blocks_the_plan_and_the_run(env, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    os.symlink(victim, env.host.path("/etc/modprobe.d/test.conf"))
    p = env.plan()["plan"]
    assert states(p)["conf"] == recipes.BLOCKED and p["blocked"]
    res = env.go(p["plan_hash"])
    assert res["status"] == "rejected" and env.auth.calls == []
    assert victim.read_text() == "keep\n"


def test_foreign_file_is_never_overwritten(env):
    with open(env.host.path("/usr/local/bin/werkzeug"), "w") as f:
        f.write("#!/bin/sh\necho mine\n")
    p = env.plan()["plan"]
    s = {x["id"]: x for x in p["steps"]}
    assert s["tool"]["state"] == recipes.BLOCKED and "fremde" in s["tool"]["note"]
    assert env.go(p["plan_hash"])["status"] == "rejected"
    assert read(env.host, "/usr/local/bin/werkzeug") == b"#!/bin/sh\necho mine\n"
    assert env.runner.calls == []


def test_own_earlier_file_may_be_rewritten(env):
    old = b"#!/bin/sh\necho old\n"
    with open(env.host.path("/usr/local/bin/werkzeug"), "wb") as f:
        f.write(old)
    env.host.remember("test", "/usr/local/bin/werkzeug", old)
    assert states(env.plan()["plan"])["tool"] == recipes.OPEN
    assert env.go()["status"] == "ok"
    assert read(env.host, "/usr/local/bin/werkzeug") == b"#!/bin/sh\necho hallo\n"


def test_state_file_is_root_only(env):
    env.go()
    assert os.stat(env.host.state_dir).st_mode & 0o777 == 0o700
    st = env.host.state("test")
    assert st["/etc/modprobe.d/test.conf"] == hashlib.sha256(b"options v4l2loopback video_nr=10\n").hexdigest()


def test_state_lives_outside_the_agent_home():
    assert recipes.STATE_DIR.startswith("/var/lib/tuxbutler-broker/")


# --- plan -------------------------------------------------------------------------------------

def test_plan_spells_out_every_root_effect(env):
    p = env.plan()["plan"]
    s = {x["id"]: x for x in p["steps"]}
    assert s["bestand"]["state"] == recipes.INFO
    assert s["office"]["effect"] == {"source": "apt", "name": "libreoffice", "from": "apt-Quellen"}
    assert s["quelle"]["effect"]["fingerprint"] == FPR
    assert s["quelle"]["effect"]["key_url"] == "https://example.org/key.asc"
    assert s["quelle"]["effect"]["content"] == SOURCES_TEXT
    assert s["quelle"]["effect"]["pref_file"] == PREF
    assert s["quelle"]["effect"]["pref_content"] == PREF_TEXT
    assert s["tool"]["effect"] == {"path": "/usr/local/bin/werkzeug", "mode": "0755",
                                   "content": "#!/bin/sh\necho hallo\n"}
    assert s["modul"]["effect"] == {"module": "v4l2loopback", "check_path": "/dev/video10"}
    # unknown to apt until the new source is read: open, checked again during the run
    assert s["neu"]["state"] == recipes.OPEN and "neuen Paketquelle" in s["neu"]["note"]
    assert s["auto"]["state"] == recipes.OWNER
    assert p["hints"] == ["Am Ende: fertig."] and p["needs_password"] and not p["blocked"]
    assert p["inventory"]["lines"][0].startswith("System:")
    assert "Installiert: vlc" in p["inventory"]["lines"]


def test_plan_changes_nothing(env):
    env.plan()
    assert env.runner.calls == [] and env.host.downloads == []
    assert not os.path.exists(env.host.state_dir)


def test_options_skip_steps(env):
    p = env.plan({"quelle": "nein"})["plan"]
    assert states(p)["quelle"] == states(p)["neu"] == recipes.SKIPPED


def test_unknown_apt_package_is_open_until_the_lists_are_read(env, rdir):
    (rdir / "test.toml").write_text(TEST_RECIPE.replace('name = "libreoffice"', 'name = "gibtsnicht"'))
    p = env.plan({"quelle": "nein"})["plan"]
    s = {x["id"]: x for x in p["steps"]}
    assert s["office"]["state"] == recipes.OPEN and not p["blocked"]
    assert s["office"]["note"] == "Paketlisten werden beim Lauf aktualisiert"
    # the run reads the lists once, first; still unknown then: it stops there
    res = env.go(options={"quelle": "nein"})
    assert env.runner.calls[0] == ("apt-get", "update", "-q")
    assert [r["step"] for r in res["results"]] == ["paketlisten", "office"]
    assert res["status"] == "stopped" and "exactly this name" in res["results"][-1]["output"]


def test_package_known_after_the_first_update_installs(env, rdir):
    (rdir / "test.toml").write_text(TEST_RECIPE.replace('name = "libreoffice"', 'name = "spaeter"'))
    orig = env.runner.run

    def update_knows(argv, timeout):
        if argv[:2] == ("apt-get", "update"):
            env.system.available.add("spaeter")
        return orig(argv, timeout)
    env.runner.run = update_knows
    res = env.go(options={"quelle": "nein"})
    assert res["status"] == "ok", res
    assert "spaeter" in env.system.installed
    assert env.runner.calls[0] == ("apt-get", "update", "-q")


def test_failed_first_update_is_reported(env):
    env.runner.update_fails = True
    orig = env.runner.run

    def fail_once(argv, timeout):
        r = orig(argv, timeout)
        env.runner.update_fails = False
        return r
    env.runner.run = fail_once
    res = env.go(options={"quelle": "nein"})
    assert res["results"][0] == {"step": "paketlisten", "status": "failed",
                                 "output": "$ apt-get update -q\nE: The repository is not signed."}
    assert res["status"] == "failed"


def test_no_update_when_no_apt_package_is_open(env):
    env.system.installed.add("libreoffice")
    res = env.go(options={"quelle": "nein"})
    assert res["status"] == "ok"
    assert ("apt-get", "update", "-q") not in env.runner.calls


def test_missing_flathub_blocks_flatpak_steps(env):
    env.system.remotes = {}
    p = env.plan()["plan"]
    assert states(p)["gimp"] == recipes.BLOCKED and "Flathub" in p["steps"][-3]["note"]


def test_inventory_warns_but_does_not_block(env):
    env.system.lspci = "01:00.0 VGA compatible controller: NVIDIA Corporation GA107\n"
    env.host.sb = True
    p = env.plan()["plan"]
    w = " ".join(p["inventory"]["warnings"])
    assert "NVIDIA" in w and "Secure Boot" in w and not p["blocked"]


def test_agent_cannot_plan_or_run(env, audit):
    assert env.plan(peer=AGENT)["status"] == "rejected"
    assert env.go("0" * 64, peer=AGENT)["status"] == "rejected"
    assert env.auth.calls == [] and env.runner.calls == []
    assert audit.tail(1)[0]["reason"] == "approver not allowed"


# --- run --------------------------------------------------------------------------------------

def test_full_run_executes_open_steps_in_order(env, audit):
    res = env.go()
    assert res["status"] == "ok", res
    assert env.auth.calls == [(OWNER.pid, OWNER.uid, START)]
    assert len(env.snap.taken) == 1
    assert [r["step"] for r in res["results"]] == ["paketlisten", "office", "quelle", "neu", "conf",
                                                   "tool", "menue", "modul", "gimp"]
    assert read(env.host, "/usr/share/keyrings/test.gpg") == KEY
    assert read(env.host, SOURCES) == SOURCES_TEXT.encode()
    assert read(env.host, PREF) == PREF_TEXT.encode()
    assert os.stat(env.host.path("/usr/local/bin/werkzeug")).st_mode & 0o777 == 0o755
    assert ("modprobe", "--", "v4l2loopback") in env.runner.calls
    assert env.host.downloads == ["https://example.org/key.asc"]
    recs = audit.tail(50)
    steps = [r for r in recs if r["action"].startswith("recipe.") and r["action"] != "recipe.run"]
    assert steps and all(r["recipe"] == "test" and len(r["recipe_sha"]) == 64
                         and len(r["plan_hash"]) == 64 for r in steps)
    assert recs[-1]["action"] == "recipe.run" and recs[-1]["status"] == "ok"
    conf = [r for r in steps if r["args"]["step"] == "conf"][0]
    assert "inhalt" not in conf["args"] and "inhalt_sha256" in conf["args"]
    assert [e["phase"] for e in env.events if e["event"] == "recipe_step"][:2] == ["start", "end"]


def test_rerun_resumes_and_needs_no_password_when_all_done(env):
    env.runner.fail_install = {"org.gimp.GIMP"}
    res = env.go()
    assert res["status"] == "stopped" and res["results"][-1]["step"] == "gimp"
    env.runner.fail_install = set()
    env.runner.calls.clear()
    p = env.plan()["plan"]
    assert [s["id"] for s in p["steps"] if s["state"] == recipes.OPEN] == ["gimp"]
    assert env.go()["status"] == "ok"
    assert env.runner.calls == [("flatpak", "--system", "install", "-y", "--noninteractive",
                                 "flathub", "org.gimp.GIMP")]
    env.auth.calls.clear()
    p = env.plan()["plan"]
    assert not p["needs_password"]
    res = env.go(p["plan_hash"])
    assert res["status"] == "ok" and res["results"] == []
    assert env.auth.calls == [] and env.snap.taken[-1:] != [res["request"]]


def test_plan_hash_mismatch_runs_nothing(env, audit):
    p = env.plan()["plan"]
    with open(env.host.path("/etc/modprobe.d/test.conf"), "wb") as f:
        f.write(b"options v4l2loopback video_nr=11\n")  # the system changed meanwhile
    res = env.go(p["plan_hash"])
    assert res == {"status": "rejected", "request": res["request"], "error": "system changed, look again"}
    assert env.auth.calls == [] and env.runner.calls == []
    assert audit.tail(1)[0]["reason"] == "system changed, look again"


def test_change_during_the_password_prompt_runs_nothing(env):
    p = env.plan()["plan"]
    host = env.host

    class Racing(FakeAuth):
        def check(self, pid, uid, start=None):
            with open(host.path("/usr/local/bin/werkzeug"), "w") as f:
                f.write("#!/bin/sh\necho owner\n")
            return True, "authorized"
    env.broker.authorizer = Racing()
    res = env.go(p["plan_hash"])
    assert res["error"] == "system changed, look again"
    assert env.runner.calls == [] and env.snap.taken == []


def test_polkit_denied_runs_nothing(env, audit):
    env.auth.ok = False
    res = env.go()
    assert res["status"] == "denied"
    assert env.runner.calls == [] and env.snap.taken == []
    assert not os.path.exists(env.host.path("/etc/modprobe.d/test.conf"))
    assert audit.tail(1)[0]["status"] == "denied"


def test_approver_without_start_time_runs_nothing(env):
    assert env.go(start=None)["error"] == "approver process unknown"
    assert env.auth.calls == [] and env.runner.calls == []


def test_fingerprint_mismatch_stops_before_anything_is_trusted(env, audit):
    env.host.served = OTHER_KEY
    res = env.go()
    assert res["status"] == "stopped"
    assert "fingerprint mismatch" in res["results"][-1]["output"]
    assert not os.path.exists(env.host.path("/usr/share/keyrings/test.gpg"))
    assert not os.path.exists(env.host.path(SOURCES)) and not os.path.exists(env.host.path(PREF))
    # the run's first update and the one before installing office; none after the key
    assert env.runner.calls.count(("apt-get", "update", "-q")) == 2
    assert [r["step"] for r in res["results"]] == ["paketlisten", "office", "quelle"]
    rec = [r for r in audit.tail(20) if r["action"] == "recipe.apt_quelle"][-1]
    assert rec["status"] == "rejected"


def test_extra_keys_in_the_download_are_refused(env):
    env.host.served = KEY + OTHER_KEY
    res = env.go()
    assert res["status"] == "stopped" and "mismatch" in res["results"][-1]["output"]
    assert not os.path.exists(env.host.path("/usr/share/keyrings/test.gpg"))


def test_package_still_unknown_after_the_new_source_stops(env):
    env.system.available.discard("neues-paket")
    env.runner.run_orig = env.runner.run

    def no_new(argv, timeout):
        r = env.runner.run_orig(argv, timeout)
        env.system.available.discard("neues-paket")
        return r
    env.runner.run = no_new
    res = env.go()
    assert res["status"] == "stopped" and res["results"][-1]["step"] == "neu"
    assert not os.path.exists(env.host.path("/etc/modprobe.d/test.conf"))


def test_module_signature_error_hands_over_and_continues(env):
    env.runner.module_fails = True
    res = env.go()
    assert res["status"] == "failed"
    mod = [r for r in res["results"] if r["step"] == "modul"][0]
    assert mod["status"] == "failed" and "MOK" in mod["handoff"]
    assert res["results"][-1]["step"] == "gimp" and res["results"][-1]["status"] == "ok"


@pytest.mark.parametrize("error", ["modprobe: ERROR: could not insert 'v4l2loopback': "
                                   "Required key not available"])
def test_module_other_signature_wording_also_hands_over(env, error):
    env.runner.module_fails, env.runner.module_error = True, error
    mod = [r for r in env.go()["results"] if r["step"] == "modul"][0]
    assert "MOK" in mod["handoff"]


def test_module_failure_without_signature_error_has_no_handoff(env):
    env.host.sb = True  # Secure Boot on alone is no reason for the MOK text
    env.runner.module_fails = True
    env.runner.module_error = "modprobe: FATAL: Module v4l2loopback not found in directory"
    mod = [r for r in env.go()["results"] if r["step"] == "modul"][0]
    assert mod["status"] == "failed" and "handoff" not in mod


def test_module_loaded_with_other_settings_says_reboot(env):
    os.makedirs(env.host.path("/sys/module/v4l2loopback"))
    orig = env.runner.run

    def loaded_no_device(argv, timeout):
        if argv[0] == "modprobe":
            env.runner.calls.append(argv)
            return StepResult(0, "")
        return orig(argv, timeout)
    env.runner.run = loaded_no_device
    mod = [r for r in env.go()["results"] if r["step"] == "modul"][0]
    assert mod["status"] == "failed" and "/dev/video10 is missing" in mod["output"]
    assert "Starte den Rechner neu" in mod["handoff"] and "MOK" not in mod["handoff"]


def test_module_outside_the_allowlist_never_runs(env, host):
    step = {"id": "m", "typ": "modul", "name": "nvidia", "pfad_da": None, "mensch": None,
            "bei_fehler": "stopp"}
    with pytest.raises(recipes.RecipeError):
        recipes.run_step(step, host, env.runner, None, recipes.new_context())
    assert env.runner.calls == []


def test_second_run_at_the_same_time_is_refused(env):
    env.broker._recipe_running = True
    assert env.go()["error"] == "a recipe is running already"


# --- sockets ----------------------------------------------------------------------------------

def test_recipes_exist_only_on_the_approve_socket(tmp_path, host, rdir):
    me = os.getuid()

    class Me(FakePolicy):
        pass

    async def scenario():
        broker = Broker(AuditLog(str(tmp_path / "audit")), Me(me, APPROVER_GID), runner=FakeRunner(),
                        recipe_host=host, recipe_dir=str(rdir))
        servers = await start_servers(broker, str(tmp_path))

        def flow():
            with Client(str(tmp_path / "broker.sock"), timeout=5) as c:
                return (c.request("recipe_plan", name="test", options={}),
                        c.request("recipe_run", name="test", options={}, plan_hash="x"))
        try:
            return await asyncio.to_thread(flow)
        finally:
            for s in servers:
                s.close()
    plan, go = asyncio.run(scenario())
    assert plan["type"] == go["type"] == "error"
    assert plan["error"] == "unknown request type: recipe_plan"


def test_agent_is_turned_away_at_the_approve_socket_for_recipes(tmp_path, host, rdir):
    me = os.getuid()

    async def scenario():
        broker = Broker(AuditLog(str(tmp_path / "audit")), FakePolicy(me, APPROVER_GID),
                        runner=FakeRunner(), recipe_host=host, recipe_dir=str(rdir))
        servers = await start_servers(broker, str(tmp_path))

        def flow():
            with Client(str(tmp_path / "approve.sock"), timeout=5) as c:
                return c.request("recipe_plan", name="test", options={})
        try:
            return await asyncio.to_thread(flow)
        finally:
            for s in servers:
                s.close()
    res = asyncio.run(scenario())
    assert res["type"] == "error" and res["error"] == "not allowed"


# --- CLI --------------------------------------------------------------------------------------

class FakeClient:
    def __init__(self, plan, run_result=None):
        self.plan, self.run_result, self.sent = plan, run_result or {"status": "ok"}, []

    def request(self, type, on_event=None, **payload):
        self.sent.append((type, payload))
        if type == "recipe_plan":
            return {"type": "result", "status": "ok", "plan": self.plan}
        if on_event:
            on_event({"event": "recipe_auth"})
            on_event({"event": "recipe_step", "step": "conf", "phase": "start"})
            on_event({"event": "recipe_step", "step": "conf", "phase": "end", "status": "ok"})
        return {"type": "result", **self.run_result}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


@pytest.fixture
def cli_plan(env, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_SESSION_TYPE", "x11")
    return env.plan()["plan"]


def _cli(monkeypatch, client, *argv, answers=()):
    answers = list(answers)
    asked = []

    def fake_input(q):
        asked.append(q)
        return answers.pop(0) if answers else "n"
    monkeypatch.setattr(cli, "_connect", lambda path: client)
    monkeypatch.setattr("builtins.input", fake_input)
    return cli.main(["rezept", *argv]), asked


def test_cli_lists_recipes(capsys):
    assert cli.main(["rezept"]) == 0
    assert "obs-studio" in capsys.readouterr().out


def test_cli_dry_run_shows_the_card_and_changes_nothing(monkeypatch, capsys, cli_plan):
    c = FakeClient(cli_plan)
    code, asked = _cli(monkeypatch, c, "test", "--trockenlauf", "--option", "quelle=ja")
    out = capsys.readouterr().out
    assert code == 0 and asked == []
    assert [t for t, _ in c.sent] == ["recipe_plan"]
    assert c.sent[0][1] == {"name": "test", "options": {"quelle": "ja"}}
    assert f"Fingerabdruck: {FPR}" in out and "      | echo hallo" in out
    assert "Sitzung: x11" in out and "Trockenlauf: nichts geändert." in out
    assert "Am Ende: fertig." in out


def test_cli_no_means_no_run(monkeypatch, capsys, cli_plan):
    c = FakeClient(cli_plan)
    code, asked = _cli(monkeypatch, c, "test", answers=["n"])
    assert code == 1 and "Passwort" in asked[0]
    assert [t for t, _ in c.sent] == ["recipe_plan"]


def test_cli_yes_sends_the_plan_hash(monkeypatch, capsys, cli_plan):
    c = FakeClient(cli_plan)
    code, _ = _cli(monkeypatch, c, "test", answers=["j"])
    out = capsys.readouterr().out
    assert c.sent[1] == ("recipe_run", {"name": "test", "options": {},
                                        "plan_hash": cli_plan["plan_hash"]})
    assert "nach deinem Passwort" in out and "conf: fertig" in out


def test_cli_blocked_plan_is_not_offered(monkeypatch, capsys, cli_plan):
    c = FakeClient({**cli_plan, "blocked": True})
    code, asked = _cli(monkeypatch, c, "test")
    assert code == 1 and asked == [] and len(c.sent) == 1


def test_cli_bad_option_syntax(monkeypatch, capsys):
    code, _ = _cli(monkeypatch, FakeClient({}), "test", "--option", "quelle")
    assert code == 2


# --- flatpak_quelle (Flathub) -------------------------------------------------------------

FLATHUB_RECIPE = """
titel = "Flathub-Test"

[[schritt]]
id = "flatpak"
typ = "paket"
titel = "Flatpak"
quelle = "apt"
name = "flatpak"

[[schritt]]
id = "flathub"
typ = "flatpak_quelle"
titel = "Flathub"
datei_url = "https://dl.flathub.org/repo/flathub.flatpakrepo"
repo_url = "https://dl.flathub.org/repo/"
fingerabdruck = "{fpr}"

[[schritt]]
id = "gimp"
typ = "paket"
titel = "GIMP"
quelle = "flatpak"
name = "org.gimp.GIMP"
"""
REPO_FILE_URL = "https://dl.flathub.org/repo/flathub.flatpakrepo"


def repo_file(key: bytes, url: str = "https://dl.flathub.org/repo/") -> bytes:
    return (f"[Flatpak Repo]\nTitle=Flathub\nUrl={url}\nHomepage=https://flathub.org/\n"
            f"GPGKey={base64.b64encode(key).decode()}\n").encode()


@pytest.fixture
def fh(env, rdir):
    key, fpr = pgp_key(b"flathub")
    sub, _ = pgp_key(b"sub", tag=14)
    (rdir / "flathub.toml").write_text(FLATHUB_RECIPE.format(fpr=fpr))
    env.system.remotes = {}
    env.system.available.add("flatpak")
    env.host.files[REPO_FILE_URL] = repo_file(key + sub)
    env.key, env.fpr = key, fpr

    def plan():
        return run(env.broker.recipe_plan(OWNER, "flathub", {}))["plan"]

    def go():
        return run(env.broker.recipe_run(OWNER, "flathub", {}, plan()["plan_hash"], START, env.emit))
    env.fplan, env.fgo = plan, go
    return env


def test_pgp_reader_takes_primary_keys_only():
    a, fa = pgp_key(b"a")
    b, fb = pgp_key(b"b")
    sub, _ = pgp_key(b"s", tag=14)
    assert recipes.pgp_primary_fingerprints(a + sub) == [fa]
    assert recipes.pgp_primary_fingerprints(a + sub + b) == [fa, fb]


@pytest.mark.parametrize("data, why", [
    (pgp_key(b"x", version=5)[0], "version 4"),
    (pgp_key(b"x", tag=5)[0], "secret"),
    (pgp_key(b"x")[0][:-3], "cut off"),
    (b"\x00garbage", "not an OpenPGP"),
])
def test_pgp_reader_refuses_what_it_does_not_understand(data, why):
    with pytest.raises(recipes.RecipeError, match=why):
        recipes.pgp_primary_fingerprints(data)


def test_flatpak_source_needs_flatpak_installed_first():
    body = FLATHUB_RECIPE.format(fpr=FPR)
    without = body.split("[[schritt]]\nid = \"flathub\"")[0].replace('name = "flatpak"', 'name = "vlc"')
    with pytest.raises(recipes.RecipeError, match="needs an earlier paket step"):
        recipes.parse("x", (without + "[[schritt]]\nid = \"flathub\"" + body.split("id = \"flathub\"")[1]).encode())
    with pytest.raises(recipes.RecipeError, match="flatpakrepo URL"):
        recipes.parse("x", body.replace("https://dl.flathub", "http://dl.flathub", 1).encode())


def test_flathub_plan_order_keeps_later_flatpaks_open(fh):
    p = fh.fplan()
    s = {x["id"]: x for x in p["steps"]}
    assert [x["id"] for x in p["steps"]] == ["flatpak", "flathub", "gimp"]
    assert (s["flatpak"]["state"], s["flathub"]["state"], s["gimp"]["state"]) == (recipes.OPEN,) * 3
    assert "Flathub" in s["gimp"]["note"] and not p["blocked"]
    assert s["flathub"]["effect"] == {"remote": "flathub", "repo_file_url": REPO_FILE_URL,
                                      "repo_url": "https://dl.flathub.org/repo/",
                                      "fingerprint": fh.fpr}
    assert fh.runner.calls == [] and fh.host.downloads == []


def test_flathub_run_adds_the_checked_remote(fh, audit):
    res = fh.fgo()
    assert res["status"] == "ok", res
    assert [r["step"] for r in res["results"]] == ["paketlisten", "flatpak", "flathub", "gimp"]
    add = [c for c in fh.runner.calls if c[:2] == ("flatpak", "remote-add")][0]
    assert add[:5] == ("flatpak", "remote-add", "--system", "--if-not-exists", "flathub")
    # flatpak gets only the checked URL and key, nothing else from the download
    assert fh.runner.repo_file == ("[Flatpak Repo]\nTitle=Flathub\nUrl=https://dl.flathub.org/repo/\n"
                                   f"GPGKey={base64.b64encode(fh.key + pgp_key(b'sub', tag=14)[0]).decode()}\n")
    assert fh.host.downloads == [REPO_FILE_URL]
    assert any(r["action"] == "recipe.flatpak_quelle" and r["status"] == "ok" for r in audit.tail(30))


def test_flathub_done_check(fh):
    fh.system.remotes = {"flathub": "https://dl.flathub.org/repo"}  # trailing slash differs
    flatpak_config(fh.host)  # gpg-verify not set: flatpak's default is on
    assert states(fh.fplan())["flathub"] == recipes.DONE
    flatpak_config(fh.host, extra="gpg-verify=true\n")
    assert states(fh.fplan())["flathub"] == recipes.DONE
    fh.system.remotes = {"flathub": "https://mirror.example.org/repo/"}
    p = fh.fplan()
    assert states(p)["flathub"] == recipes.BLOCKED and p["blocked"]


@pytest.mark.parametrize("config", ["gpg-verify=false\n", "gpg-verify=0\n", "GPG-off", None, "other"])
def test_flathub_without_signature_check_blocks(fh, config):
    fh.system.remotes = {"flathub": "https://dl.flathub.org/repo/"}
    if config == "other":  # the config has no group for flathub
        with open(fh.host.path(recipes.FLATPAK_REPO_CONFIG), "w") as f:
            f.write('[remote "fremd"]\nurl=https://dl.flathub.org/repo/\n')
    elif config == "GPG-off":  # another remote's setting does not count for flathub
        flatpak_config(fh.host, extra='gpg-verify=true\n[remote "x"]\ngpg-verify=false\n')
    elif config is not None:
        flatpak_config(fh.host, extra=config)
    p = fh.fplan()
    note = {x["id"]: x for x in p["steps"]}["flathub"].get("note", "")
    if config == "GPG-off":
        assert states(p)["flathub"] == recipes.DONE
        return
    assert states(p)["flathub"] == recipes.BLOCKED and p["blocked"]
    assert ("Signaturprüfung" in note) if config and "gpg" in config else ("nicht lesbar" in note)


def test_flathub_rerun_is_done(fh):
    assert fh.fgo()["status"] == "ok"
    p = fh.fplan()
    assert set(states(p).values()) == {recipes.DONE} and not p["needs_password"]


@pytest.mark.parametrize("served", ["other", "extra", "url", "nokey"])
def test_flathub_key_or_url_mismatch_adds_nothing(fh, served):
    other, _ = pgp_key(b"other")
    fh.host.files[REPO_FILE_URL] = {
        "other": repo_file(other), "extra": repo_file(fh.key + other),
        "url": repo_file(fh.key, "https://evil.example.org/repo/"),
        "nokey": b"[Flatpak Repo]\nUrl=https://dl.flathub.org/repo/\n"}[served]
    res = fh.fgo()
    assert res["status"] == "stopped" and res["results"][-1]["step"] == "flathub"
    assert "mismatch" in res["results"][-1]["output"] or "Url is" in res["results"][-1]["output"]
    assert not any(c[:2] == ("flatpak", "remote-add") for c in fh.runner.calls)
    assert fh.system.remotes == {} and "org.gimp.GIMP" not in fh.system.flatpaks


# --- no gpg: keys are read and written by tuxbutler itself ---------------------------------

def armor(raw: bytes) -> bytes:
    crc = base64.b64encode(recipes._crc24(raw).to_bytes(3, "big")).decode()
    return ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(raw).decode()
            + f"\n={crc}\n-----END PGP PUBLIC KEY BLOCK-----\n").encode()


def test_recipes_never_call_gpg():
    import inspect
    src = inspect.getsource(recipes)
    assert "subprocess" not in src and '"gpg"' not in src and "--show-keys" not in src


def test_armored_key_is_written_as_the_checked_binary_keyring(env):
    sub, _ = pgp_key(b"sub", tag=14)
    env.host.served = armor(KEY + sub)
    assert env.go()["status"] == "ok"
    assert read(env.host, "/usr/share/keyrings/test.gpg") == KEY + sub
    assert recipes.pgp_primary_fingerprints(read(env.host, "/usr/share/keyrings/test.gpg")) == [FPR]


def test_secret_key_in_the_download_is_refused(env):
    env.host.served = pgp_key(b"main", tag=5)[0]
    res = env.go()
    assert res["status"] == "stopped" and "secret" in res["results"][-1]["output"]
    assert not os.path.exists(env.host.path("/usr/share/keyrings/test.gpg"))


@pytest.mark.parametrize("data, why", [
    (KEY + pgp_key(b"s", version=3, tag=14)[0], "version 4"),
    (KEY + b"\xac\x03abc", "unexpected packet type 11"),
])
def test_reader_refuses_odd_keyrings(data, why):
    with pytest.raises(recipes.RecipeError, match=why):
        recipes.verified_key(data, FPR)


def test_keyring_with_another_key_blocks_the_plan(env):
    with open(env.host.path("/usr/share/keyrings/test.gpg"), "wb") as f:
        f.write(OTHER_KEY)
    p = env.plan()["plan"]
    assert states(p)["quelle"] == recipes.BLOCKED and "anderen Schlüssel" in p["steps"][2]["note"]


def put(host, p, data, mode=0o644):
    with open(host.path(p), "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(host.path(p), mode)


def test_keyring_with_the_right_key_and_same_sources_is_done(env):
    put(env.host, "/usr/share/keyrings/test.gpg", KEY)
    put(env.host, SOURCES, SOURCES_TEXT)
    put(env.host, PREF, PREF_TEXT)
    assert states(env.plan()["plan"])["quelle"] == recipes.DONE
    os.unlink(env.host.path(PREF))  # the pin is part of the done-check
    assert states(env.plan()["plan"])["quelle"] == recipes.OPEN


# --- deb822 sources, pin, the vendor's own files ----------------------------------------------

def done_source(env, sources=SOURCES_TEXT, ring=KEY):
    put(env.host, "/usr/share/keyrings/test.gpg", ring)
    put(env.host, SOURCES, sources)
    put(env.host, PREF, PREF_TEXT)
    return {x["id"]: x for x in env.plan()["plan"]["steps"]}["quelle"]


# What a vendor's package may write itself: same fields, other bytes.
VENDOR_SOURCES = ("# Written by the vendor package\nX-Repolib-Name: Test\ntypes: deb\n"
                  "Architectures: amd64\nURIs: https://example.org/repo/\nSuites: stable\n"
                  "Components: main\nArchitectures: amd64\nSigned-By: /usr/share/keyrings/test.gpg\n")


def test_vendor_rewritten_sources_and_keyring_count_as_done(env):
    sub, _ = pgp_key(b"sub", tag=14)
    assert done_source(env, VENDOR_SOURCES, KEY + sub + OTHER_KEY)["state"] == recipes.DONE


@pytest.mark.parametrize("change", [
    "Enabled: no\n", "Trusted: yes\n", "Architectures: i386\n",
    "\nTypes: deb\nURIs: https://evil.example.org/\nSuites: x\nComponents: main\n"])
def test_sources_with_other_fields_are_foreign(env, change):
    s = done_source(env, SOURCES_TEXT + change)
    assert s["state"] == recipes.BLOCKED and "anderem Inhalt" in s["note"]


@pytest.mark.parametrize("old, new", [
    ("https://example.org/repo", "https://example.org/other"),
    ("Suites: stable", "Suites: unstable"),
    ("Components: main", "Components: main contrib"),
    ("/usr/share/keyrings/test.gpg", "/usr/share/keyrings/other.gpg"),
])
def test_sources_with_other_values_are_foreign(env, old, new):
    assert done_source(env, SOURCES_TEXT.replace(old, new))["state"] == recipes.BLOCKED


def test_deb822_reader():
    f = recipes.deb822_fields(VENDOR_SOURCES)
    assert f == recipes.deb822_fields(SOURCES_TEXT)
    assert f["uris"] == ("https://example.org/repo",)
    assert recipes.deb822_fields(" x\nTypes: deb\n") is None  # continuation without a field
    assert recipes.deb822_fields("Types: deb\nURIs:\n https://example.org/repo\n")["uris"] == \
        ("https://example.org/repo",)  # folded value
    assert recipes.deb822_fields("no colon here\n") is None
    assert recipes.deb822_fields("") is None
    assert recipes.deb822_fields("Suites: a\nSuites: a\n") is None  # only Architectures may repeat
    assert recipes.deb822_fields("Architectures: amd64\nArchitectures: i386\n") is None


def test_foreign_pref_blocks(env):
    put(env.host, PREF, "Package: *\nPin: origin example.org\nPin-Priority: 1000\n")
    s = {x["id"]: x for x in env.plan()["plan"]["steps"]}["quelle"]
    assert s["state"] == recipes.BLOCKED and PREF in s["note"]


EDGE_SOURCES = "/etc/apt/sources.list.d/microsoft-edge.sources"
EDGE_LIST = "/etc/apt/sources.list.d/microsoft-edge.list"
EDGE_RECIPE = TEST_RECIPE.replace("/etc/apt/sources.list.d/test.sources", EDGE_SOURCES)


@pytest.fixture
def edge(env, rdir):
    (rdir / "test.toml").write_text(EDGE_RECIPE)
    env.runner.run_orig = env.runner.run

    def update(argv, timeout):  # the new source makes neues-paket known
        if argv[:2] == ("apt-get", "update") and env.host.exists(EDGE_SOURCES):
            env.system.available.add("neues-paket")
        return env.runner.run_orig(argv, timeout)
    env.runner.run = update
    return env


@pytest.mark.parametrize("line", [
    "deb [arch=amd64] https://packages.microsoft.com/repos/edge stable main",
    "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-edge.gpg] "
    "http://packages.microsoft.com/repos/edge stable main",
    "deb [arch=arm64,amd64] https://packages.microsoft.com/repos/edge stable main",
])
def test_edge_legacy_list_is_replaced_like_the_package_does(edge, line):
    put(edge.host, EDGE_LIST, f"### THIS FILE IS AUTOMATICALLY CONFIGURED ###\n{line}\n")
    p = edge.plan()["plan"]
    s = {x["id"]: x for x in p["steps"]}["quelle"]
    assert s["state"] == recipes.OPEN and s["effect"]["removes"] == [EDGE_LIST] and not p["blocked"]
    res = edge.go(p["plan_hash"])
    assert res["status"] == "ok", res
    assert not edge.host.lexists(EDGE_LIST) and edge.host.exists(EDGE_SOURCES)
    q = [r for r in res["results"] if r["step"] == "quelle"][0]
    assert any(b.endswith(EDGE_LIST) for b in q["backups"])
    assert states(edge.plan()["plan"])["quelle"] == recipes.DONE


@pytest.mark.parametrize("text", [
    "deb [arch=amd64] https://packages.microsoft.com/repos/edge stable main\ndeb https://evil.example.org/ x main\n",
    "deb [arch=i386] https://packages.microsoft.com/repos/edge stable main\n",
    "deb [arch=amd64] https://packages.microsoft.com/repos/edge stable main contrib\n",
    "# only a comment\n",
])
def test_other_content_in_the_legacy_list_blocks(edge, text):
    put(edge.host, EDGE_LIST, text)
    p = edge.plan()["plan"]
    s = {x["id"]: x for x in p["steps"]}["quelle"]
    assert s["state"] == recipes.BLOCKED and EDGE_LIST in s["note"]
    assert edge.go(p["plan_hash"])["status"] == "rejected"
    assert read(edge.host, EDGE_LIST) == text.encode()


def test_legacy_list_only_for_its_own_sources_file(env):
    # test.sources has no legacy form: a microsoft-edge.list stays untouched and unasked
    put(env.host, EDGE_LIST, "deb [arch=amd64] https://packages.microsoft.com/repos/edge stable main\n")
    s = {x["id"]: x for x in env.plan()["plan"]["steps"]}["quelle"]
    assert s["state"] == recipes.OPEN and "removes" not in s["effect"]


def test_obs_recipe_edge_legacy_line_matches_the_old_recipe_line():
    _list, rx = recipes.LEGACY_LISTS[EDGE_SOURCES]
    assert _list == EDGE_LIST
    old = ("deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-edge.gpg] "
           "https://packages.microsoft.com/repos/edge stable main")
    assert rx.fullmatch(old)


@pytest.mark.parametrize("before", [None, "existing"])
def test_failed_update_after_the_source_restores_every_file(env, before):
    if before:
        own = b"Types: deb\nURIs: https://example.org/old\nSuites: stable\nComponents: main\n"
        put(env.host, SOURCES, own, 0o600)
        env.host.remember("test", SOURCES, own)
    orig = env.runner.run

    def fail_after_source(argv, timeout):
        if argv[:2] == ("apt-get", "update") and env.host.exists(SOURCES) and \
                read(env.host, SOURCES) == SOURCES_TEXT.encode():
            env.runner.calls.append(argv)
            return StepResult(100, "E: The repository does not have a Release file.")
        return orig(argv, timeout)
    env.runner.run = fail_after_source
    res = env.go()
    q = [r for r in res["results"] if r["step"] == "quelle"][0]
    assert q["status"] == "failed" and "Release file" in q["output"]
    assert f"{SOURCES} restored" in q["output"] and f"{PREF} restored" in q["output"]
    assert not env.host.lexists(PREF) and not env.host.lexists("/usr/share/keyrings/test.gpg")
    if before:
        assert read(env.host, SOURCES) == own
        assert os.stat(env.host.path(SOURCES)).st_mode & 0o777 == 0o600
    else:
        assert not env.host.lexists(SOURCES)
    assert res["status"] == "stopped"  # the source step has no bei_fehler: the run stops


# --- flow -------------------------------------------------------------------------------------

def test_bei_fehler_on_a_package_step(env, rdir):
    (rdir / "test.toml").write_text(TEST_RECIPE.replace('name = "libreoffice"\n',
                                                        'name = "libreoffice"\nbei_fehler = "weiter"\n'))
    env.runner.fail_install = {"libreoffice"}
    res = env.go()
    assert res["status"] == "failed"
    assert [r["status"] for r in res["results"] if r["step"] == "office"] == ["failed"]
    assert res["results"][-1]["step"] == "gimp" and res["results"][-1]["status"] == "ok"
    with pytest.raises(recipes.RecipeError, match="bei_fehler"):
        recipes.parse("x", one('id = "p"\ntyp = "paket"\ntitel = "x"\nquelle = "apt"\nname = "vlc"\n'
                               'bei_fehler = "egal"\n'))


def test_cli_dry_run_of_a_blocked_plan_says_so(monkeypatch, capsys, cli_plan):
    c = FakeClient({**cli_plan, "blocked": True})
    code, asked = _cli(monkeypatch, c, "test", "--trockenlauf")
    out = capsys.readouterr().out
    assert code == 1 and asked == [] and len(c.sent) == 1
    assert "würde so nicht laufen" in out and "nichts geändert" in out


def test_cli_card_shows_pin_and_removal(monkeypatch, capsys, cli_plan):
    plan = dict(cli_plan, steps=[dict(s) for s in cli_plan["steps"]])
    q = [s for s in plan["steps"] if s["id"] == "quelle"][0]
    q["effect"] = dict(q["effect"], removes=[EDGE_LIST])
    _cli(monkeypatch, FakeClient(plan), "test", "--trockenlauf")
    out = capsys.readouterr().out
    assert f"Vorrang {PREF}:" in out and "      | Pin-Priority: 1" in out
    assert f"entfernt {EDGE_LIST}" in out


def test_cli_prints_backups(capsys):
    cli._print_event({"event": "recipe_step", "phase": "end", "step": "conf", "status": "ok",
                      "backups": ["/x/backup/test/r1/etc/modprobe.d/test.conf"]})
    assert "alte Fassung gesichert: /x/backup/test/r1/etc/modprobe.d/test.conf" in capsys.readouterr().out


# --- malformed values -------------------------------------------------------------------------

@pytest.mark.parametrize("step", [
    'id = "x"\ntyp = ["datei"]\ntitel = "x"\n',
    'id = "x"\ntyp = { a = 1 }\ntitel = "x"\n',
    'id = "x"\ntyp = 3\ntitel = "x"\n',
    GOOD_FILE.replace('modus = "0644"', 'modus = ["0644"]'),
    GOOD_FILE.replace('modus = "0644"', 'modus = { a = 1 }'),
    GOOD_FILE.replace('modus = "0644"', 'modus = 644'),
    GOOD_FILE.replace('pfad = "/etc/modprobe.d/a.conf"', 'pfad = ["/etc/modprobe.d/a.conf"]'),
    GOOD_FILE.replace('inhalt = "# a\\n"', 'inhalt = 1'),
    'id = "m"\ntyp = "modul"\ntitel = "x"\nname = ["v4l2loopback"]\n',
    'id = "m"\ntyp = "modul"\ntitel = "x"\nname = { a = 1 }\n',
    'id = "m"\ntyp = "modul"\ntitel = "x"\nname = "v4l2loopback"\nbei_fehler = ["weiter"]\n',
    'id = "m"\ntyp = "modul"\ntitel = "x"\nname = "v4l2loopback"\npfad_da = 1\n',
    'id = "p"\ntyp = "paket"\ntitel = "x"\nquelle = ["apt"]\nname = "vlc"\n',
    'id = "p"\ntyp = "paket"\ntitel = "x"\nquelle = "apt"\nname = ["vlc"]\n',
    'id = ["p"]\ntyp = "paket"\ntitel = "x"\nquelle = "apt"\nname = "vlc"\n',
    'id = "p"\ntyp = "paket"\ntitel = ["x"]\nquelle = "apt"\nname = "vlc"\n',
    'id = "u"\ntyp = "nutzer"\ntitel = "x"\naktion = ["autostart"]\napp = "a.desktop"\n',
    'id = "h"\ntyp = "hinweis"\ntitel = "x"\ntext = 1\n',
    GOOD_FILE + 'wenn = ["x"]\n',
])
def test_malformed_values_are_recipe_errors(step):
    with pytest.raises(recipes.RecipeError):
        recipes.parse("x", one(step))


@pytest.mark.parametrize("bad", [
    source(fpr=["A"]).decode(), source(pin="[1]").decode().replace('"[1]"', "[1]"),
    source().decode().replace('schluesselbund = "/usr/share/keyrings/x.gpg"', "schluesselbund = 1"),
    source().decode().replace('quelldatei = "/etc/apt/sources.list.d/x.sources"', "quelldatei = []"),
    'titel = "T"\n[optionen.o]\nfrage = "f"\nwerte = ["a"]\nstandard = ["a"]\n[[schritt]]\n' + GOOD_FILE,
    'titel = "T"\n[optionen.o]\nfrage = "f"\nwerte = [["a"]]\nstandard = "a"\n[[schritt]]\n' + GOOD_FILE,
    'titel = "T"\n[optionen.o]\nfrage = "f"\nwerte = ["a"]\nstandard = "a"\n[[schritt]]\n'
    + GOOD_FILE + 'wenn = { o = { x = 1 } }\n',
    'titel = 1\n[[schritt]]\n' + GOOD_FILE,
    'titel = "T"\nbeschreibung = []\n[[schritt]]\n' + GOOD_FILE,
    'titel = "T"\noptionen = 1\n[[schritt]]\n' + GOOD_FILE,
    'titel = "T"\nschritt = [1]\n',
    'titel = "T"\nschritt = 1\n',
])
def test_malformed_recipe_values_are_recipe_errors(bad):
    with pytest.raises(recipes.RecipeError):
        recipes.parse("x", bad.encode() if isinstance(bad, str) else bad)


@pytest.mark.parametrize("crc", ["=!!!!", "=AA", "=AAAA=="])
def test_malformed_armor_checksum_is_a_recipe_error(crc):
    raw = b"\x99\x00\x05hello-key"
    armored = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(raw).decode()
               + f"\n{crc}\n-----END PGP PUBLIC KEY BLOCK-----\n")
    with pytest.raises(recipes.RecipeError, match="checksum"):
        recipes.dearmor(armored.encode())


@pytest.mark.parametrize("body", ["@@@@", "QUJDä", "QUJDRA="])
def test_malformed_armor_base64_is_a_recipe_error(body):
    armored = f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{body}\n-----END PGP PUBLIC KEY BLOCK-----\n"
    with pytest.raises(recipes.RecipeError, match="base64"):
        recipes.dearmor(armored.encode())


def test_malformed_key_download_stops_the_run(env):
    env.host.served = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n%%%%\n=@@@@\n-----END PGP PUBLIC KEY BLOCK-----\n"
    res = env.go()
    assert res["status"] == "stopped" and "base64" in res["results"][-1]["output"]


# --- content rules for module configuration ---------------------------------------------------

def datei(path: str, content: str) -> bytes:
    return one(f'id = "f"\ntyp = "datei"\ntitel = "x"\npfad = "{path}"\nmodus = "0644"\n'
               f"inhalt = '''\n{content}'''\n")


@pytest.mark.parametrize("content", [
    "options v4l2loopback devices=1 video_nr=10\n",
    "# comment\n\noptions v4l2loopback exclusive_caps=1\n",
    '  options\tv4l2loopback card_label="OBS Virtual Camera"\n',
])
def test_modprobe_d_allows_options_for_allowed_modules(content):
    recipes.parse("x", datei("/etc/modprobe.d/a.conf", content))


@pytest.mark.parametrize("content", [
    "install v4l2loopback /bin/sh -c id\n",
    "remove v4l2loopback /bin/true\n",
    "softdep v4l2loopback pre: nvidia\n",
    "blacklist nouveau\n",
    "alias foo v4l2loopback\n",
    "options nvidia NVreg_x=1\n",
    "options\n",
    "options v4l2loopback x=1 \\\ninstall\n",
    "# harmless \\\nblacklist nouveau\n",
])
def test_modprobe_d_refuses_everything_else(content):
    with pytest.raises(recipes.RecipeError, match="modprobe.d|backslash|protected"):
        recipes.parse("x", datei("/etc/modprobe.d/a.conf", content))


@pytest.mark.parametrize("content, ok", [
    ("v4l2loopback\n", True), ("# c\n; c\n\nv4l2loopback\n", True),
    ("nvidia\n", False), ("v4l2loopback\nbluetooth\n", False), ("v4l2loopback x=1\n", False),
    ("v4l2loop\\\nback\n", False),
])
def test_modules_load_d_names_only_allowed_modules(content, ok):
    data = datei("/etc/modules-load.d/a.conf", content)
    if ok:
        recipes.parse("x", data)
    else:
        with pytest.raises(recipes.RecipeError, match="modules-load.d"):
            recipes.parse("x", data)


# --- no shadowing of system commands or menu entries -----------------------------------------

@pytest.mark.parametrize("taken, step", [
    ("/usr/bin/werkzeug", "tool"), ("/usr/sbin/werkzeug", "tool"), ("/bin/werkzeug", "tool"),
    ("/sbin/werkzeug", "tool"),
    ("/usr/share/applications/werkzeug.desktop", "menue"),
    ("/var/lib/flatpak/exports/share/applications/werkzeug.desktop", "menue"),
])
def test_shadowing_a_system_name_blocks_the_plan(env, taken, step):
    os.makedirs(os.path.dirname(env.host.path(taken)), exist_ok=True)
    os.symlink("/nonexistent", env.host.path(taken))  # even a dangling link takes the name
    p = env.plan()["plan"]
    s = {x["id"]: x for x in p["steps"]}[step]
    assert s["state"] == recipes.BLOCKED and taken in s["note"] and p["blocked"]


def test_shadowing_is_checked_again_at_run_time(env, host):
    step = [s for s in recipes.load("test", str(env.broker.recipe_dir)).steps if s["id"] == "tool"][0]
    os.makedirs(host.path("/usr/bin"))
    open(host.path("/usr/bin/werkzeug"), "w").close()
    with pytest.raises(recipes.RecipeError, match="/usr/bin/werkzeug"):
        recipes.run_step(step, host, env.runner, recipes.load("test", str(env.broker.recipe_dir)),
                         recipes.new_context("r1"))
    assert not host.lexists("/usr/local/bin/werkzeug")


# --- backups ----------------------------------------------------------------------------------

def test_replaced_files_are_backed_up_per_run(env, audit):
    old = b"#!/bin/sh\necho old\n"
    put(env.host, "/usr/local/bin/werkzeug", old, 0o755)
    env.host.remember("test", "/usr/local/bin/werkzeug", old)
    res = env.go()
    tool = [r for r in res["results"] if r["step"] == "tool"][0]
    want = os.path.join(env.host.state_dir, "backup", "test", res["request"], "usr/local/bin/werkzeug")
    assert tool["backups"] == [want]
    with open(want, "rb") as f:
        assert f.read() == old
    assert os.stat(want).st_mode & 0o777 == 0o600
    assert os.stat(os.path.join(env.host.state_dir, "backup")).st_mode & 0o077 == 0
    rec = [r for r in audit.tail(50) if r["action"] == "recipe.datei" and r["status"] == "ok"
           and r["args"]["step"] == "tool"][0]
    assert rec["backups"] == [want]
    # files that did not exist before have no backup
    assert "backups" not in [r for r in res["results"] if r["step"] == "conf"][0]


def test_keyring_and_sources_are_backed_up_before_replacing(env):
    put(env.host, "/usr/share/keyrings/test.gpg", OTHER_KEY)
    env.host.remember("test", "/usr/share/keyrings/test.gpg", OTHER_KEY)
    res = env.go()
    q = [r for r in res["results"] if r["step"] == "quelle"][0]
    assert [os.path.relpath(b, env.host.state_dir) for b in q["backups"]] == [
        f"backup/test/{res['request']}/usr/share/keyrings/test.gpg"]
    with open(q["backups"][0], "rb") as f:
        assert f.read() == OTHER_KEY


# --- who may own a recipe when root reads it --------------------------------------------------

def test_root_reads_only_root_owned_unwritable_recipes(rdir, monkeypatch):
    monkeypatch.setattr(recipes.os, "geteuid", lambda: 0)
    with pytest.raises(recipes.RecipeError, match="not owned by root alone"):
        recipes.load("test", str(rdir))  # files of the test user, not uid 0
    monkeypatch.setattr(recipes, "RECIPE_OWNER", os.getuid())
    os.chmod(rdir, 0o755)
    os.chmod(rdir / "test.toml", 0o644)
    assert recipes.load("test", str(rdir)).title == "Testrezept"
    os.chmod(rdir / "test.toml", 0o664)
    with pytest.raises(recipes.RecipeError, match="recipe test is not owned"):
        recipes.load("test", str(rdir))
    os.chmod(rdir / "test.toml", 0o644)
    os.chmod(rdir, 0o757)
    with pytest.raises(recipes.RecipeError, match="recipe directory is not owned"):
        recipes.load("test", str(rdir))
    os.chmod(rdir, 0o755)


def test_non_root_reads_recipes_without_the_owner_check(rdir):
    os.chmod(rdir / "test.toml", 0o666)
    assert os.geteuid() != 0 and recipes.load("test", str(rdir)).title == "Testrezept"


# --- a6: abort, summary, conditional hints, owner steps in German ---------------------------

def test_client_gone_stops_before_the_next_step_and_resumes(env, audit):
    ends = []

    async def emit(ev):
        if ev.get("phase") == "end":
            ends.append(ev["step"])
    gone = lambda: "office" in ends  # noqa: E731 - the owner pressed Ctrl-C during "office"
    p = env.plan()["plan"]
    res = run(env.broker.recipe_run(OWNER, "test", {}, p["plan_hash"], START, emit, gone))
    assert res["status"] == "aborted" and "error" not in res
    assert [r["step"] for r in res["results"]] == ["paketlisten", "office"]
    assert not os.path.exists(env.host.path(SOURCES))  # the next step never started
    last = audit.tail(1)[0]
    assert last["action"] == "recipe.run" and last["status"] == "aborted"
    assert last["reason"] == "owner client disconnected"
    assert not any(r["status"] == "error" for r in audit.tail(50))
    # Resume: the next run re-plans from the real state; "office" is done now.
    states_now = states(env.plan()["plan"])
    assert states_now["office"] == recipes.DONE and states_now["quelle"] == recipes.OPEN
    assert env.go()["status"] == "ok"


def test_broken_pipe_on_emit_ends_as_aborted_not_internal_error(env, audit):
    seen = []

    async def emit(ev):
        seen.append(ev)
        if len(seen) > 3:  # gone at "office: start": writing to it fails from then on
            raise BrokenPipeError(32, "Broken pipe")
    p = env.plan()["plan"]
    res = run(env.broker.recipe_run(OWNER, "test", {}, p["plan_hash"], START, emit))
    assert res["status"] == "aborted"
    assert [r["step"] for r in res["results"]] == ["paketlisten", "office"]  # office finished
    assert audit.tail(1)[0]["status"] == "aborted"


def test_gone_during_the_password_prompt_runs_nothing(env, audit):
    p = env.plan()["plan"]
    res = run(env.broker.recipe_run(OWNER, "test", {}, p["plan_hash"], START, env.emit, lambda: True))
    assert res == {"status": "aborted", "request": res["request"], "results": []}
    assert env.snap.taken == [] and env.runner.calls == []
    assert audit.tail(1)[0]["status"] == "aborted"


def test_closing_the_approve_socket_mid_step_aborts_cleanly(tmp_path, system, host, rdir):
    """The real path: the CLI process dies (Ctrl-C) while a step runs. The step finishes,
    the next one never starts, the audit says aborted."""
    import socket as socketmod
    import threading
    import time as timemod

    from tuxbutler.protocol import encode
    release, started = threading.Event(), threading.Event()

    class Blocking(SystemRunner):
        def run(self, argv, timeout):
            if argv[:2] == ("apt-get", "update") and not started.is_set():
                started.set()
                release.wait(10)  # the running step outlives the client
            return super().run(argv, timeout)

    class Me(FakePolicy):
        def may_approve(self, peer):
            return peer.uid == os.getuid()

    audit_log = AuditLog(str(tmp_path / "audit"))
    runner = Blocking(system, host)

    async def scenario():
        broker = Broker(audit_log, Me(990, APPROVER_GID), runner=runner, authorizer=FakeAuth(),
                        elevated_snapshotter=FakeSnap(), recipe_host=host, recipe_dir=str(rdir))
        plan = (await broker.recipe_plan(OWNER, "test", {}))["plan"]
        servers = await start_servers(broker, str(tmp_path))

        def flow():
            s = socketmod.socket(socketmod.AF_UNIX)
            s.connect(str(tmp_path / "approve.sock"))
            s.sendall(encode({"id": 1, "type": "recipe_run", "name": "test", "options": {},
                              "plan_hash": plan["plan_hash"]}))
            started.wait(5)
            s.close()  # Ctrl-C: the process and its socket are gone
            timemod.sleep(0.2)
            release.set()
            for _ in range(100):
                recs = [r for r in audit_log.tail(50) if r["action"] == "recipe.run"]
                if recs and recs[-1]["status"] not in ("pending", "approved"):
                    return recs[-1]
                timemod.sleep(0.05)
            return None
        try:
            return await asyncio.to_thread(flow)
        finally:
            for srv in servers:
                srv.close()
    last = asyncio.run(scenario())
    assert last is not None and last["status"] == "aborted", last
    names = [c[-1] for c in runner.calls if "install" in c]
    assert names == []  # "office" never started after the client left


def test_obs_mok_hint_names_the_bitlocker_recovery_key():
    s = {x["id"]: x for x in recipes.load("obs-studio").steps}
    text = s["kamera-laden"]["mensch"]
    assert "BitLocker-Wiederherstellungsschlüssel bereit" in text and "Dual-Boot" in text
    assert text.index("BitLocker") < text.index("1. Im Terminal")  # before the key is enrolled


def test_obs_logout_hint_only_after_a_fresh_flathub_install():
    s = {x["id"]: x for x in recipes.load("obs-studio").steps}
    assert s["abmelden"]["nur_wenn_neu"] == ["obs", "edge-flathub"]


@pytest.mark.parametrize("extra, why", [
    ('nur_wenn_neu = ["gibtsnicht"]\n', "no earlier paket step"),
    ('nur_wenn_neu = ["f"]\n', "no earlier paket step"),  # a datei step, not a package
    ('nur_wenn_neu = []\n', "at least one"),
])
def test_conditional_hint_names_earlier_package_steps_only(extra, why):
    data = one(GOOD_FILE) + (b'[[schritt]]\nid = "h"\ntyp = "hinweis"\ntitel = "x"\ntext = "t"\n'
                             + extra.encode())
    with pytest.raises(recipes.RecipeError, match=why):
        recipes.parse("x", data)


def test_plan_carries_hint_texts_and_conditions(env, rdir):
    (rdir / "test.toml").write_text(TEST_RECIPE.replace('text = "Am Ende: fertig."',
                                                        'text = "Am Ende: fertig."\nnur_wenn_neu = ["gimp"]'))
    p = env.plan()["plan"]
    tip = [s for s in p["steps"] if s["id"] == "tipp"][0]
    assert tip["text"] == "Am Ende: fertig." and tip["nur_wenn_neu"] == ["gimp"]
    assert p["hints"] == ["Am Ende: fertig."]


class EventClient(FakeClient):
    """Plays the given events during recipe_run and answers with run_result."""

    def __init__(self, plan, events=(), run_result=None, interrupt=False):
        super().__init__(plan, run_result)
        self.events, self.interrupt = list(events), interrupt

    def request(self, type, on_event=None, **payload):
        if type == "recipe_run":
            self.sent.append((type, payload))
            for ev in self.events:
                on_event(ev)
            if self.interrupt:
                raise KeyboardInterrupt
            return {"type": "result", **self.run_result}
        return super().request(type, on_event, **payload)


def _end(step, status="ok", **kw):
    return {"event": "recipe_step", "phase": "end", "step": step, "status": status, **kw}


def _no_owner_steps(plan):
    return dict(plan, steps=[s for s in plan["steps"] if s["state"] != "owner"])


def test_cli_ctrl_c_at_the_question_exits_130_without_traceback(monkeypatch, capsys, cli_plan):
    def interrupted(q=""):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_connect", lambda path: FakeClient(cli_plan))
    monkeypatch.setattr("builtins.input", interrupted)
    assert cli.main(["rezept", "test"]) == 130
    err = capsys.readouterr().err
    assert "Abgebrochen. Nichts geändert." in err and "Traceback" not in err


def test_cli_ctrl_c_during_the_run_exits_130_and_says_what_happens(monkeypatch, capsys, cli_plan):
    c = EventClient(cli_plan, [{"event": "recipe_auth"}], interrupt=True)
    code, _ = _cli(monkeypatch, c, "test", answers=["j"])
    err = capsys.readouterr().err
    assert code == 130 and "Traceback" not in err
    assert "Abgebrochen" in err and "laufender Schritt wird noch fertig" in err


def test_cli_clean_run_ends_with_alles_erledigt(monkeypatch, capsys, cli_plan):
    c = EventClient(_no_owner_steps(cli_plan), [_end("conf")],
                    run_result={"status": "ok", "results": [{"step": "conf", "status": "ok"}]})
    code, _ = _cli(monkeypatch, c, "test", answers=["j"])
    out = capsys.readouterr().out
    assert code == 0 and out.rstrip().endswith("Alles erledigt.")


def test_cli_failed_run_does_not_say_alles_erledigt(monkeypatch, capsys, cli_plan):
    c = EventClient(_no_owner_steps(cli_plan), [_end("modul", "failed")],
                    run_result={"status": "failed", "results": []})
    code, _ = _cli(monkeypatch, c, "test", answers=["j"])
    out = capsys.readouterr().out
    assert code == 1 and "Alles erledigt." not in out and "Nicht alles hat geklappt" in out


def test_cli_nothing_open_also_ends_with_alles_erledigt(monkeypatch, capsys, cli_plan):
    plan = dict(_no_owner_steps(cli_plan), needs_password=False)
    code, asked = _cli(monkeypatch, FakeClient(plan), "test")
    out = capsys.readouterr().out
    assert code == 0 and asked == [] and out.rstrip().endswith("Alles erledigt.")


def test_cli_repeats_the_secure_boot_handoff_in_the_summary(monkeypatch, capsys, cli_plan):
    hand = "Schlüssel bestätigen (MOK). BitLocker-Wiederherstellungsschlüssel bereithalten."
    c = EventClient(_no_owner_steps(cli_plan), [_end("modul", "failed", handoff=hand)],
                    run_result={"status": "failed", "results": []})
    _cli(monkeypatch, c, "test", answers=["j"])
    out = capsys.readouterr().out
    assert out.count(hand) == 2
    tail = out[out.index("Am Ende: fertig."):]  # after the recipe's own hints
    assert "Noch offen, das machst du selbst:" in tail and hand in tail


def _conditional(plan, cond):
    steps = [dict(s, nur_wenn_neu=cond) if s["id"] == "tipp" else s for s in plan["steps"]]
    return dict(_no_owner_steps(dict(plan, steps=steps)))


@pytest.mark.parametrize("results, shown", [
    ([{"step": "gimp", "status": "ok"}], True),       # installed in this run
    ([{"step": "conf", "status": "ok"}], False),      # rerun: gimp was there already
    ([{"step": "gimp", "status": "failed"}], False),  # not installed
])
def test_cli_logout_hint_only_after_a_fresh_install(monkeypatch, capsys, cli_plan, results, shown):
    c = EventClient(_conditional(cli_plan, ["gimp"]), [],
                    run_result={"status": "ok", "results": results})
    _cli(monkeypatch, c, "test", answers=["j"])
    assert ("Am Ende: fertig." in capsys.readouterr().out) == shown


def test_cli_logout_hint_not_shown_when_nothing_was_open(monkeypatch, capsys, cli_plan):
    plan = dict(_conditional(cli_plan, ["gimp"]), needs_password=False)
    _cli(monkeypatch, FakeClient(plan), "test")
    assert "Am Ende: fertig." not in capsys.readouterr().out


def test_cli_dry_run_still_lists_conditional_hints(monkeypatch, capsys, cli_plan):
    _cli(monkeypatch, FakeClient(_conditional(cli_plan, ["gimp"])), "test", "--trockenlauf")
    assert "Am Ende: fertig." in capsys.readouterr().out


def test_cli_option_error_from_the_broker_is_german(monkeypatch, capsys, env, rdir):
    res = env.plan({"quelle": "vielleicht"})

    class Refusing(FakeClient):
        def request(self, type, on_event=None, **payload):
            return {"type": "result", **res}
    code, _ = _cli(monkeypatch, Refusing({}), "test", "--option", "quelle=vielleicht")
    err = capsys.readouterr().err
    assert code == 1 and err.startswith("Fehler: Option quelle: vielleicht ist nicht möglich")


@pytest.fixture
def owner_butler(tmp_path, monkeypatch):
    """A butler in a pretend account where GIMP and Edge are installed."""
    from tuxbutler import butler as bt
    apps = tmp_path / "share"
    (apps / "applications").mkdir(parents=True)
    for did, name in (("org.gimp.GIMP", "GIMP"), ("microsoft-edge", "Microsoft Edge")):
        (apps / "applications" / f"{did}.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName={name}\nExec={did}\n")
    home = tmp_path / "owner"
    (home / ".config").mkdir(parents=True)
    made = bt.Butler(home=str(home), data_dirs=[str(apps)])
    monkeypatch.setattr(bt, "Butler", lambda: made)
    return made


def test_cli_owner_questions_are_german(monkeypatch, capsys, cli_plan, owner_butler):
    plan = dict(cli_plan, needs_password=False)
    code, asked = _cli(monkeypatch, FakeClient(plan), "test", answers=["j"])
    out = capsys.readouterr().out
    assert asked == ["GIMP beim Anmelden starten (org.gimp.GIMP.desktop in den Autostart-Ordner "
                     "kopieren)? [j/N] "]
    assert "at login" not in out and "Erledigt." in out and "done:" not in out
    assert owner_butler.history()[-1]["action"] == "user.autostart_add"


def test_cli_failed_owner_step_is_no_clean_run(monkeypatch, capsys, cli_plan, owner_butler):
    monkeypatch.setattr(owner_butler, "run", lambda req: {"status": "failed", "error": "kaputt"})
    code, _ = _cli(monkeypatch, FakeClient(dict(cli_plan, needs_password=False)), "test",
                   answers=["j"])
    out = capsys.readouterr().out
    assert code == 1 and "Fehler: kaputt" in out and "Alles erledigt." not in out
