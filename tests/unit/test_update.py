"""Self-update (spec §12.1): versions, release key, signature, tarball safety, release
discovery, backup/rollback, status + notice, CLI root checks, broker actions, unit files."""

import asyncio
import configparser
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from conftest import AGENT, OWNER, run
from test_session import Recorder

from tuxbutler import __version__, cli, tools, updater
from tuxbutler.actions import ACTIONS, CONFIRM, NEVER, READ, SERVICE_POLICY
from tuxbutler.audit import AuditLog
from tuxbutler.butler import Butler
from tuxbutler.session import Session
from tuxbutler.updater import (Layout, Refused, Release, UpdateError, Updater, check_signers,
                               is_newer, parse_release, parse_version, safe_extract)

REPO = Path(__file__).resolve().parents[2]
UNITS = REPO / "packaging/systemd"
HAS_KEYGEN = shutil.which("ssh-keygen") is not None
needs_keygen = pytest.mark.skipif(not HAS_KEYGEN, reason="ssh-keygen not installed")


# --- versions ---------------------------------------------------------------------------
def test_version_order_including_pre_releases():
    order = ["0.1.0a1", "0.1.0a2", "0.1.0b1", "0.1.0rc1", "0.1.0", "0.1.1a1", "0.1.1", "0.2",
             "0.10.0", "1.0.0rc3", "1.0"]
    for lo, hi in zip(order, order[1:]):
        assert is_newer(hi, lo) and not is_newer(lo, hi), (lo, hi)


def test_version_equal_is_not_newer():
    assert not is_newer("0.1.0a1", "0.1.0a1")
    assert not is_newer("v1.0", "1.0.0")  # tag prefix and trailing zeros do not count
    assert parse_version("1.0") == parse_version("1.0.0") == parse_version("v1")


@pytest.mark.parametrize("bad", ["", "latest", "1.0-beta", "1.0.dev1", "1.0a", "1.0post1",
                                 "1..0", "../1.0", "1.2.3.4.5", None, 1.0])
def test_version_refuses_anything_else(bad):
    with pytest.raises(ValueError):
        parse_version(bad)


def test_installed_version_is_the_package_version():
    assert parse_version(__version__)
    assert updater.tree_version(str(REPO)) == __version__


# --- release key ------------------------------------------------------------------------
def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_shipped_signers_file_has_exactly_the_release_key(tmp_path):
    lines = updater.signer_lines(str(REPO / "packaging/release-signers"))
    assert len(lines) == 1
    principal, options, keytype, _key = lines[0].split()
    assert (principal, options, keytype) == (
        "release@istarium", 'namespaces="tuxbutler-release"', "ssh-ed25519")


def test_missing_or_comment_only_signers_refuse(tmp_path):
    with pytest.raises(Refused):
        check_signers(str(tmp_path / "absent"), keygen="/usr/bin/ssh-keygen")
    f = _write(tmp_path / "signers", "# comment\n\n   \n  # indented comment\n")
    with pytest.raises(Refused):
        check_signers(str(f), keygen="/usr/bin/ssh-keygen")


def test_missing_ssh_keygen_refuses(tmp_path, monkeypatch):
    f = _write(tmp_path / "signers", 'release@istarium namespaces="tuxbutler-release" ssh-ed25519 AAAA\n')
    monkeypatch.setattr(updater, "ssh_keygen", lambda: None)
    with pytest.raises(Refused, match="ssh-keygen"):
        check_signers(str(f))


def test_signers_must_be_root_owned_when_run_as_root(tmp_path, monkeypatch):
    f = _write(tmp_path / "signers", 'release@istarium ssh-ed25519 AAAA\n')
    monkeypatch.setattr(updater.os, "geteuid", lambda: 0)
    with pytest.raises(Refused, match="owned by root"):
        check_signers(str(f), keygen="/usr/bin/ssh-keygen")  # owned by the test user


# --- real signature with a throwaway key --------------------------------------------------
@pytest.fixture
def release_key(tmp_path):
    if not HAS_KEYGEN:
        pytest.skip("ssh-keygen not installed")
    key = tmp_path / "key" / "release"
    key.parent.mkdir()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
                   check=True)
    pub = (key.parent / "release.pub").read_text().strip()
    signers = _write(tmp_path / "etc/release-signers",
                     f'# test key\n{updater.PRINCIPAL} namespaces="{updater.NAMESPACE}" {pub}\n')
    return key, signers


def sign(key, path, namespace=updater.NAMESPACE):
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace, str(path)],
                   check=True, capture_output=True)
    return Path(str(path) + ".sig")


def make_tarball(path, version, files=None, inner_version=None):
    """A release tarball the way `git archive --prefix=tuxbutler-<v>/` builds it."""
    top = f"tuxbutler-{version}"
    files = files if files is not None else {
        "src/tuxbutler/__init__.py": f'"""tuxbutler"""\n\n__version__ = "{inner_version or version}"\n',
        "dev/install-files.sh": "#!/bin/sh\n",
        "tests/security/test_x.py": "def test_x():\n    pass\n",
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mode = len(data), 0o644
            tf.addfile(info, io.BytesIO(data))
    return path


@needs_keygen
def test_real_signature_verifies_and_tampering_fails(tmp_path, release_key):
    key, signers = release_key
    tar = make_tarball(tmp_path / "tuxbutler-0.2.0.tar.gz", "0.2.0")
    sig = sign(key, tar)
    updater.verify_signature(str(tar), str(sig), str(signers))
    raw = bytearray(tar.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    tar.write_bytes(bytes(raw))
    with pytest.raises(UpdateError, match="signature check failed"):
        updater.verify_signature(str(tar), str(sig), str(signers))


@needs_keygen
def test_signature_with_other_key_or_namespace_fails(tmp_path, release_key):
    key, signers = release_key
    tar = make_tarball(tmp_path / "t.tar.gz", "0.2.0")
    with pytest.raises(UpdateError):
        updater.verify_signature(str(tar), str(sign(key, tar, namespace="file")), str(signers))
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    (tmp_path / "t.tar.gz.sig").unlink()
    with pytest.raises(UpdateError):
        updater.verify_signature(str(tar), str(sign(other, tar)), str(signers))


@needs_keygen
def test_release_script_dry_run_syntax_and_refusals(tmp_path):
    script = REPO / "dev/release.sh"
    assert subprocess.run(["sh", "-n", str(script)]).returncode == 0
    r = subprocess.run(["sh", str(script), "--dry-run", "not-a-version", "/dev/null"],
                       capture_output=True, text=True, cwd=REPO)
    assert r.returncode != 0 and "not a version" in r.stderr
    r = subprocess.run(["sh", str(script), "0.1.0", "/dev/null"], capture_output=True, text=True,
                       cwd=REPO, env={**os.environ, "TUXBUTLER_RELEASE_SIGNERS": "/dev/null"})
    assert r.returncode != 0 and "only with --dry-run" in r.stderr
    text = script.read_text()
    assert "glab release create" in text and "mymuc/tuxbutler" in text
    assert text.rindex('if [ "$DRY" -eq 1 ]') < text.rindex("glab release create")


# --- tarball safety ---------------------------------------------------------------------
def _tar_with(path, *members):
    """members: (TarInfo, bytes or None)."""
    with tarfile.open(path, "w:gz") as tf:
        for info, data in members:
            if data is not None:
                info.size = len(data)
            tf.addfile(info, io.BytesIO(data) if data is not None else None)
    return path


def _ti(name, kind=tarfile.REGTYPE, link=""):
    info = tarfile.TarInfo(name)
    info.type, info.linkname, info.mode = kind, link, 0o644
    return info


TOP = "tuxbutler-0.2.0"


def test_safe_extract_good_tree_with_inner_symlink(tmp_path):
    tar = _tar_with(tmp_path / "t.tgz", (_ti(f"{TOP}/a.txt"), b"x"), (_ti(f"{TOP}/d", tarfile.DIRTYPE), None),
                    (_ti(f"{TOP}/d/link", tarfile.SYMTYPE, "../a.txt"), None))
    tree = safe_extract(str(tar), str(tmp_path / "out"), "0.2.0")
    assert Path(tree, "a.txt").read_text() == "x"
    assert os.readlink(Path(tree, "d/link")) == "../a.txt"


@pytest.mark.parametrize("member", [
    (_ti("/etc/passwd"), b"x"),
    (_ti(f"{TOP}/../evil"), b"x"),
    (_ti(f"{TOP}/a/../../evil"), b"x"),
    (_ti("other-1.0/a"), b"x"),
    (_ti(f"{TOP}/link", tarfile.SYMTYPE, "/etc/shadow"), None),
    (_ti(f"{TOP}/link", tarfile.SYMTYPE, "../../etc"), None),
    (_ti(f"{TOP}/hard", tarfile.LNKTYPE, f"{TOP}/a.txt"), None),
    (_ti(f"{TOP}/dev", tarfile.CHRTYPE), None),
    (_ti(f"{TOP}/blk", tarfile.BLKTYPE), None),
    (_ti(f"{TOP}/fifo", tarfile.FIFOTYPE), None),
], ids=["absolute", "dotdot", "dotdot-deep", "other-top", "abs-link", "link-out", "hardlink",
        "chardev", "blockdev", "fifo"])
def test_safe_extract_refuses_and_writes_nothing(tmp_path, member):
    tar = _tar_with(tmp_path / "t.tgz", (_ti(f"{TOP}/a.txt"), b"x"), member)
    out = tmp_path / "out"
    with pytest.raises(UpdateError):
        safe_extract(str(tar), str(out), "0.2.0")
    assert not out.exists()
    assert not (tmp_path / "evil").exists()


def test_safe_extract_caps_size_and_count(tmp_path, monkeypatch):
    tar = _tar_with(tmp_path / "t.tgz", *[(_ti(f"{TOP}/f{i}"), b"12345") for i in range(5)])
    monkeypatch.setattr(updater, "MAX_MEMBERS", 3)
    with pytest.raises(UpdateError, match="too many"):
        safe_extract(str(tar), str(tmp_path / "o1"), "0.2.0")
    monkeypatch.setattr(updater, "MAX_MEMBERS", 100)
    monkeypatch.setattr(updater, "MAX_UNPACKED", 12)
    with pytest.raises(UpdateError, match="too large"):
        safe_extract(str(tar), str(tmp_path / "o2"), "0.2.0")


def test_safe_extract_refuses_garbage(tmp_path):
    bad = tmp_path / "t.tgz"
    bad.write_bytes(b"not a tarball")
    with pytest.raises(UpdateError):
        safe_extract(str(bad), str(tmp_path / "o"), "0.2.0")


def test_tree_version_is_read_not_run(tmp_path):
    _write(tmp_path / "src/tuxbutler/__init__.py", 'import os; os._exit(3)\n__version__ = "9.9"\n')
    assert updater.tree_version(str(tmp_path)) == "9.9"
    with pytest.raises(UpdateError):
        updater.tree_version(str(tmp_path / "missing"))


# --- release discovery ------------------------------------------------------------------
def _release_json(tag="v0.2.0", names=None, scheme="https"):
    version = tag.removeprefix("v")
    names = names or [f"tuxbutler-{version}.tar.gz", f"tuxbutler-{version}.tar.gz.sig"]
    return {"tag_name": tag, "name": "x", "assets": {
        "sources": [{"format": "zip", "url": "https://gitlab.com/src.zip"}],
        "links": [{"name": n, "url": f"{scheme}://gitlab.com/uploads/{n}"} for n in names]}}


def test_parse_release_takes_exactly_the_named_assets():
    data = _release_json(names=["notes.txt", "tuxbutler-0.2.0.tar.gz", "tuxbutler-0.2.0.tar.gz.sig",
                                "tuxbutler-0.1.0.tar.gz"])
    rel = parse_release(data)
    assert rel == Release("v0.2.0", "0.2.0", "https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz",
                          "https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz.sig")


@pytest.mark.parametrize("data", [
    None, [], {}, {"tag_name": 5},
    {"tag_name": "latest", "assets": {"links": []}},
    _release_json(names=["tuxbutler-0.2.0.tar.gz"]),  # no signature
    _release_json(names=["tuxbutler-0.3.0.tar.gz", "tuxbutler-0.3.0.tar.gz.sig"]),  # wrong version
    _release_json(scheme="http"),
    _release_json(names=["tuxbutler-0.2.0.tar.gz", "tuxbutler-0.2.0.tar.gz",
                         "tuxbutler-0.2.0.tar.gz.sig"]),
    {"tag_name": "v0.2.0", "assets": "nope"},
], ids=["none", "list", "empty", "tag-int", "tag-word", "no-sig", "wrong-version", "http",
        "duplicate", "assets-str"])
def test_parse_release_refuses(data):
    with pytest.raises(UpdateError):
        parse_release(data)


def test_latest_release_uses_the_fixed_source():
    asked = []

    def get(url, cap):
        asked.append((url, cap))
        return json.dumps([_release_json()]).encode()
    assert updater.latest_release(get).version == "0.2.0"
    assert asked == [("https://gitlab.com/api/v4/projects/mymuc%2Ftuxbutler/releases"
                      "?order_by=released_at&sort=desc&per_page=1", updater.MAX_API)]
    with pytest.raises(UpdateError, match="no release"):
        updater.latest_release(lambda u, c: b"[]")
    with pytest.raises(UpdateError, match="not a list"):
        updater.latest_release(lambda u, c: json.dumps(_release_json()).encode())
    with pytest.raises(UpdateError, match="not JSON"):
        updater.latest_release(lambda u, c: b"<html>")


def test_fetch_refuses_plain_http_and_http_redirects():
    with pytest.raises(UpdateError, match="https"):
        updater.fetch("http://gitlab.com/x", 10)
    with pytest.raises(UpdateError):
        updater.fetch("file:///etc/passwd", 10)
    h = updater._HttpsOnlyRedirect()
    req = urllib.request.Request("https://gitlab.com/a")
    with pytest.raises(urllib.error.URLError):
        h.redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")
    assert h.redirect_request(req, None, 302, "Found", {}, "https://cdn.example/x") is not None


def test_fetch_caps_size(monkeypatch):
    class Resp(io.BytesIO):
        headers = {}

        def geturl(self):
            return "https://gitlab.com/x"

    class Opener:
        def open(self, req, timeout):
            assert timeout == updater.HTTP_TIMEOUT
            return Resp(b"x" * 11)
    monkeypatch.setattr(updater, "_OPENER", Opener())
    with pytest.raises(UpdateError, match="larger"):
        updater.fetch("https://gitlab.com/x", 10)
    assert updater.fetch("https://gitlab.com/x", 11) == b"x" * 11


# --- status, notice, opt-in -------------------------------------------------------------
def test_status_file_is_world_readable_and_holds_no_more_than_needed(tmp_path):
    p = tmp_path / "state/status.json"
    updater.write_status({"from": "0.1", "to": "0.2", "result": "updated", "reason": "",
                          "mode": "auto", "time": "2026-12-12T10:00:00+00:00"}, str(p))
    assert stat.S_IMODE(p.stat().st_mode) == 0o644
    assert stat.S_IMODE(p.parent.stat().st_mode) == 0o755
    assert updater.read_status(str(p))["to"] == "0.2"
    p.write_text("[1]")
    assert updater.read_status(str(p)) is None
    assert updater.read_status(str(tmp_path / "missing")) is None


def test_notice_texts():
    base = {"from": "0.1.0a1", "to": "0.1.0a2", "time": "2026-12-12T10:00:00+00:00", "reason": "tests"}
    assert "updated from 0.1.0a1 to 0.1.0a2" in updater.notice_text({**base, "result": "updated"})
    rb = updater.notice_text({**base, "result": "rolled_back"})
    assert "undone" in rb and "tests" in rb and "0.1.0a1 is still installed" in rb
    assert "failed" in updater.notice_text({**base, "result": "failed"})
    for quiet in ("up_to_date", "refused", "off", None):
        assert updater.notice_text({**base, "result": quiet}) is None


def test_session_shows_update_notice_once(tmp_path):
    status = tmp_path / "status.json"
    ui = Recorder()
    s = Session(ui, butler=Butler(home=str(tmp_path / "home")))
    assert s.announce_update(str(status)) is False  # no status yet
    updater.write_status({"from": "0.1", "to": "0.2", "result": "updated", "reason": "",
                          "time": "2026-12-12T10:00:00+00:00"}, str(status))
    assert s.announce_update(str(status)) is True
    assert s.announce_update(str(status)) is False
    assert len(ui.kinds("note")) == 1 and "0.2" in ui.kinds("note")[0][1]
    seen = tmp_path / "home/.local/state/tuxbutler/update-seen"
    assert seen.read_text().strip() == "2026-12-12T10:00:00+00:00"
    # A newer result shows again; an unremarkable one never does.
    updater.write_status({"from": "0.2", "to": "0.3", "result": "rolled_back", "reason": "tests red",
                          "time": "2026-12-13T10:00:00+00:00"}, str(status))
    assert s.announce_update(str(status)) is True
    updater.write_status({"from": "0.2", "to": "0.3", "result": "up_to_date", "reason": "",
                          "time": "2026-12-14T10:00:00+00:00"}, str(status))
    assert s.announce_update(str(status)) is False
    assert len(ui.kinds("note")) == 2


def test_autoupdate_flag_default_off(tmp_path):
    flag = tmp_path / "etc/tuxbutler/autoupdate"
    assert updater.autoupdate_enabled(str(flag)) is False
    updater.set_autoupdate(True, str(flag))
    assert updater.autoupdate_enabled(str(flag)) is True
    assert stat.S_IMODE(flag.stat().st_mode) == 0o644
    updater.set_autoupdate(False, str(flag))
    assert updater.autoupdate_enabled(str(flag)) is False
    flag.write_text("yes\n")
    assert updater.autoupdate_enabled(str(flag)) is False  # only exactly "on"


# --- CLI --------------------------------------------------------------------------------
def test_cli_update_and_autoupdate_need_root(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_is_root", lambda: False)
    monkeypatch.setattr(updater, "Updater", lambda *a, **k: pytest.fail("must not start"))
    assert cli.main(["update"]) == 1
    assert cli.main(["update", "--auto"]) == 1
    assert "sudo tuxbutler update" in capsys.readouterr().err
    monkeypatch.setattr(updater, "set_autoupdate", lambda on: pytest.fail("must not write"))
    assert cli.main(["autoupdate", "on"]) == 1
    assert cli.main(["autoupdate", "off"]) == 1


def test_cli_check_without_root(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_is_root", lambda: False)

    class U:
        def check(self):
            return {"installed": "0.1.0a1", "latest": "0.2.0", "update_available": True,
                    "autoupdate": False, "release_key": False, "key_problem": "no release key"}
    monkeypatch.setattr(updater, "Updater", U)
    assert cli.main(["update", "--check"]) == 0
    out = capsys.readouterr().out
    assert "latest: 0.2.0" in out and "update available: yes" in out and "no release key" in out


def test_cli_check_and_auto_exclude_each_other():
    with pytest.raises(SystemExit):
        cli.main(["update", "--check", "--auto"])


def test_cli_autoupdate_status_and_on(monkeypatch, capsys, tmp_path):
    flag = tmp_path / "autoupdate"
    monkeypatch.setattr(updater, "AUTOUPDATE_FLAG", str(flag))
    monkeypatch.setattr(updater, "autoupdate_enabled", lambda path=str(flag): flag.exists()
                        and flag.read_text().strip() == "on")
    monkeypatch.setattr(updater, "set_autoupdate", lambda on: flag.write_text("on" if on else "off"))
    monkeypatch.setattr(updater, "signer_lines", lambda path=None: [])
    assert cli.main(["autoupdate"]) == 0
    assert "off" in capsys.readouterr().out
    monkeypatch.setattr(cli, "_is_root", lambda: True)
    assert cli.main(["autoupdate", "on"]) == 0
    assert "no release key" in capsys.readouterr().out
    assert cli.main(["autoupdate", "status"]) == 0
    assert "Automatic updates: on" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and capsys.readouterr().out.strip() == f"tuxbutler {__version__}"


# --- the whole update with fakes --------------------------------------------------------
class Commands:
    """Fake system: install-files.sh writes into the test root; systemd-run = security tests."""

    def __init__(self, layout, install_rc=0, check_rc=0, restart_rc=0):
        self.layout, self.install_rc, self.check_rc, self.restart_rc = layout, install_rc, check_rc, restart_rc
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        if argv[0] == "sh":
            lib = Path(self.layout.lib, "tuxbutler")
            lib.mkdir(parents=True, exist_ok=True)
            (lib / "__init__.py").write_text('__version__ = "0.2.0"\n')
            _write(Path(self.layout.path("etc/systemd/system/tuxbutler-brokerd.service")), "new unit\n")
            _write(Path(self.layout.path("etc/systemd/system/tuxbutler-extra.timer")), "added\n")
            return self.install_rc, "install output"
        if argv[0] == "systemd-run":
            return self.check_rc, "1 failed, 20 passed"
        if argv[:2] == ["systemctl", "restart"]:
            return self.restart_rc, ""
        return 0, ""

    def names(self):
        return [c[0] if c[0] != "systemctl" else f"systemctl {c[1]}" for c in self.calls]


@pytest.fixture
def world(tmp_path, release_key):
    key, signers = release_key
    root = tmp_path / "root"
    layout = Layout(str(root))
    _write(Path(layout.lib, "tuxbutler/__init__.py"), '__version__ = "0.1.0a1"\n')
    _write(root / "etc/systemd/system/tuxbutler-brokerd.service", "old unit\n")
    _write(root / "etc/systemd/system/other.service", "not ours\n")
    tar = make_tarball(tmp_path / "dl/tuxbutler-0.2.0.tar.gz", "0.2.0")
    sig = sign(key, tar)
    served = {
        updater.RELEASE_API: json.dumps([_release_json()]).encode(),
        "https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz": tar.read_bytes(),
        "https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz.sig": sig.read_bytes(),
    }
    flag = tmp_path / "etc/autoupdate"

    def make(commands=None, pytest_ok=True, **kw):
        cmds = commands or Commands(layout)
        u = Updater(layout, get=lambda url, cap: served[url], command=cmds, signers=str(signers),
                    flag=str(flag), cache=str(tmp_path / "cache/update"),
                    lock=str(tmp_path / "cache/update.lock"), status=str(tmp_path / "status.json"),
                    audit=AuditLog(str(tmp_path / "audit")), installed="0.1.0a1",
                    has_pytest=lambda: pytest_ok, owner=lambda: "owner", out=io.StringIO(), **kw)
        return u, cmds
    return {"make": make, "layout": layout, "root": root, "served": served, "flag": flag,
            "tmp": tmp_path, "tar": tar}


def _status(world):
    return json.loads((world["tmp"] / "status.json").read_text())


def _audit(world):
    return AuditLog(str(world["tmp"] / "audit")).tail(10)


@needs_keygen
def test_update_success_installs_restarts_checks_and_records(world):
    u, cmds = world["make"]()
    o = u.run(auto=False, strict=True)
    assert (o.result, o.old, o.new) == ("updated", "0.1.0a1", "0.2.0"), o.reason
    assert cmds.names() == ["sh", "systemctl restart", "systemctl is-active", "systemctl is-active",
                            "systemd-run"]
    install = cmds.calls[0]
    assert install[1].endswith("tuxbutler-0.2.0/dev/install-files.sh")
    check = cmds.calls[-1]
    assert "Environment=SUDO_USER=owner" in check and "Environment=TUXBUTLER_SECURITY_TESTS=1" in check
    assert check[-5:] == ["pytest", "tests/security", "-q", "-p", "no:cacheprovider"]
    st = _status(world)
    assert (st["from"], st["to"], st["result"], st["mode"]) == ("0.1.0a1", "0.2.0", "updated", "manual")
    rec = _audit(world)[-1]
    assert rec["action"] == "tuxbutler.update" and rec["status"] == "updated"
    assert not (world["tmp"] / "cache/update/download").exists()  # download cleaned up


@needs_keygen
def test_failed_security_tests_roll_back(world):
    updater.set_autoupdate(True, str(world["flag"]))
    u, cmds = world["make"](Commands(world["layout"], check_rc=1))
    o = u.run(auto=True, strict=True)
    assert o.result == "rolled_back" and "security tests failed" in o.reason
    root = world["root"]
    assert Path(world["layout"].lib, "tuxbutler/__init__.py").read_text() == '__version__ = "0.1.0a1"\n'
    assert (root / "etc/systemd/system/tuxbutler-brokerd.service").read_text() == "old unit\n"
    assert not (root / "etc/systemd/system/tuxbutler-extra.timer").exists()
    assert (root / "etc/systemd/system/other.service").exists()  # not ours, never touched
    names = cmds.names()
    assert names[names.index("systemd-run") + 1:][:1] == ["systemctl daemon-reload"]
    assert names[-3:] == ["systemctl restart", "systemctl is-active", "systemctl is-active"]
    st = _status(world)
    assert st["result"] == "rolled_back" and st["mode"] == "auto"
    assert _audit(world)[-1]["status"] == "rolled_back"


@needs_keygen
def test_failed_install_rolls_back_without_tests(world):
    u, cmds = world["make"](Commands(world["layout"], install_rc=2))
    o = u.run(auto=False, strict=True)
    assert o.result == "rolled_back" and "install failed (exit 2)" in o.reason
    assert "systemd-run" not in cmds.names()
    assert (world["root"] / "etc/systemd/system/tuxbutler-brokerd.service").read_text() == "old unit\n"


@needs_keygen
def test_auto_does_nothing_when_switched_off(world):
    u, cmds = world["make"]()
    o = u.run(auto=True, strict=True)
    assert o.result == "off" and not cmds.calls
    assert not (world["tmp"] / "status.json").exists()


@needs_keygen
def test_up_to_date_does_not_download(world):
    asked = []
    u, cmds = world["make"]()
    u.installed = "0.2.0"
    get = u.get
    u.get = lambda url, cap: asked.append(url) or get(url, cap)
    assert u.run(auto=False, strict=True).result == "up_to_date"
    assert asked == [updater.RELEASE_API] and not cmds.calls


@needs_keygen
def test_check_reports_without_downloading_the_tarball(world):
    asked = []
    u, _ = world["make"]()
    get = u.get
    u.get = lambda url, cap: asked.append(url) or get(url, cap)
    info = u.check()
    assert info == {"installed": "0.1.0a1", "autoupdate": False, "release_key": True,
                    "latest": "0.2.0", "update_available": True}
    assert asked == [updater.RELEASE_API]


@needs_keygen
def test_tampered_download_never_installs(world):
    url = "https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz"
    raw = bytearray(world["served"][url])
    raw[-10] ^= 0xFF
    world["served"][url] = bytes(raw)
    u, cmds = world["make"]()
    o = u.run(auto=False, strict=True)
    assert o.result == "failed" and "signature" in o.reason and not cmds.calls
    assert _audit(world)[-1]["status"] == "failed"


@needs_keygen
def test_version_inside_must_match_the_tag(world, release_key, tmp_path):
    key, _ = release_key
    tar = make_tarball(tmp_path / "x/tuxbutler-0.2.0.tar.gz", "0.2.0", inner_version="0.1.0")
    sig = sign(key, tar)
    world["served"]["https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz"] = tar.read_bytes()
    world["served"]["https://gitlab.com/uploads/tuxbutler-0.2.0.tar.gz.sig"] = sig.read_bytes()
    u, cmds = world["make"]()
    o = u.run(auto=False, strict=True)
    assert o.result == "failed" and "contains version 0.1.0" in o.reason and not cmds.calls


@needs_keygen
def test_empty_signers_refuse_before_any_download(world, tmp_path):
    u, cmds = world["make"]()
    u.signers = str(_write(tmp_path / "empty-signers", "# no key yet\n"))
    u.get = lambda url, cap: pytest.fail("no download without a key")
    o = u.run(auto=False, strict=True)
    assert o.result == "refused" and "no release key" in o.reason and not cmds.calls
    assert _status(world)["result"] == "refused"


@needs_keygen
def test_missing_pytest_fails_strict_and_warns_manual(world):
    u, cmds = world["make"](pytest_ok=False)
    o = u.run(auto=False, strict=True)
    assert o.result == "failed" and "pytest" in o.reason and not cmds.calls
    u, cmds = world["make"](pytest_ok=False)
    o = u.run(auto=False, strict=False)
    assert o.result == "updated" and "pytest" in o.reason
    assert "systemd-run" not in cmds.names()


@needs_keygen
def test_second_update_at_the_same_time_is_refused(world):
    import fcntl
    u, cmds = world["make"]()
    os.makedirs(os.path.dirname(u.lock), exist_ok=True)
    with open(u.lock, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        o = u.run(auto=False, strict=True)
    assert o.result == "refused" and "another update" in o.reason and not cmds.calls


def test_backup_restore_round_trip_with_symlinks(tmp_path):
    layout = Layout(str(tmp_path / "root"))
    _write(Path(layout.lib, "tuxbutler/x.py"), "old\n")
    link = Path(layout.path("usr/local/bin/tuxbutler"))
    link.parent.mkdir(parents=True)
    link.symlink_to("/usr/lib/tuxbutler/bin/tuxbutler")
    _write(Path(layout.path("etc/tuxbutler/release-signers")), "key A\n")
    _write(Path(layout.path("etc/tuxbutler/autoupdate")), "on\n")
    m = updater.backup(layout, str(tmp_path / "bak"))
    assert "usr/local/bin/tuxbutler" in m["files"] and "etc/tuxbutler/autoupdate" not in m["files"]
    shutil.rmtree(layout.lib)
    link.unlink()
    _write(Path(layout.path("etc/tuxbutler/release-signers")), "key B\n")
    updater.restore(layout, str(tmp_path / "bak"))
    assert Path(layout.lib, "tuxbutler/x.py").read_text() == "old\n"
    assert os.readlink(link) == "/usr/lib/tuxbutler/bin/tuxbutler"
    assert Path(layout.path("etc/tuxbutler/release-signers")).read_text() == "key A\n"
    assert Path(layout.path("etc/tuxbutler/autoupdate")).read_text() == "on\n"


def test_owner_name_from_group(monkeypatch, tmp_path):
    monkeypatch.setattr(updater, "DEV_OWNER_FILE", str(tmp_path / "none"))

    class G:
        gr_mem = ["alice"]
    monkeypatch.setattr(updater.grp, "getgrnam", lambda name: G())
    assert updater.owner_name() == "alice"
    G.gr_mem = ["bad name; rm"]
    assert updater.owner_name() is None


# --- broker actions ---------------------------------------------------------------------
def test_update_actions_tiers_and_argv():
    check, upd = ACTIONS["sys.update_check"], ACTIONS["sys.update"]
    assert check.tier_for({}) == READ and upd.tier_for({}) == CONFIRM
    assert check.params == {} and upd.params == {}
    assert check.build({})[0].argv == ("/usr/lib/tuxbutler/bin/tuxbutler", "update", "--check")
    assert upd.build({})[0].argv == ("systemctl", "start", "--no-block", "--",
                                     "tuxbutler-update-now.service")


@pytest.mark.parametrize("args", [{"version": "0.0.1"}, {"source": "https://evil"}, {"auto": True}])
def test_agent_cannot_choose_version_source_or_mode(args):
    from tuxbutler.validate import ValidationError
    for name in ("sys.update", "sys.update_check"):
        with pytest.raises(ValidationError):
            ACTIONS[name].validate(args)


def test_update_units_are_not_service_actions(system):
    for unit in ("tuxbutler-update.timer", "tuxbutler-update.service", "tuxbutler-update-now.service"):
        assert unit not in SERVICE_POLICY
        for verb in ("start", "stop", "disable"):
            a = ACTIONS[f"svc.{verb}"]
            assert a.tier_for(a.validate({"unit": unit})) == NEVER


def test_update_tools_described():
    t = {x["name"]: x for x in tools.tool_list()}
    assert "approves" in t["sys_update"]["description"]
    assert "approves" not in t["sys_update_check"]["description"]
    assert t["sys_update"]["inputSchema"]["properties"] == {}


def test_sys_update_waits_for_the_owner(make_broker, runner):
    async def scenario():
        broker = make_broker()
        events = []

        async def emit(ev):
            events.append(ev)
        task = asyncio.create_task(broker.call(AGENT, "sys.update", {}, emit))
        while not events:
            await asyncio.sleep(0.01)
        assert not runner.calls
        assert broker.decide(AGENT, events[0]["request"], True)["status"] == "rejected"
        assert broker.decide(OWNER, events[0]["request"], True)["status"] == "approved"
        return await task
    res = run(scenario())
    assert res["status"] == "ok" and "Update started" in res["output"]
    assert runner.calls == [("systemctl", "start", "--no-block", "--", "tuxbutler-update-now.service")]


# --- unit files and scripts -------------------------------------------------------------
def _unit(name):
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string((UNITS / name).read_text())
    return cp


def _hardening(name):
    lines = (UNITS / name).read_text().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("# --- hardening"))
    end = lines.index("# --- end hardening ---")
    return [l for l in lines[start + 1:end] if not l.startswith("#")]


def test_update_units():
    auto, now = _unit("tuxbutler-update.service"), _unit("tuxbutler-update-now.service")
    assert auto["Service"]["Type"] == now["Service"]["Type"] == "oneshot"
    assert auto["Service"]["ExecStart"] == "/usr/lib/tuxbutler/bin/tuxbutler update --auto"
    assert now["Service"]["ExecStart"] == "/usr/lib/tuxbutler/bin/tuxbutler update"
    assert "Install" not in now and "Install" not in auto  # started by timer / broker only
    h = _hardening("tuxbutler-update.service")
    assert h == _hardening("tuxbutler-update-now.service")
    for line in ("ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "NoNewPrivileges=yes",
                 "UMask=0022", "StateDirectory=tuxbutler-update"):
        assert line in h
    rw = " ".join(l for l in h if l.startswith("ReadWritePaths="))
    assert "/home" not in rw and "/var/lib/tuxbutler " not in rw + " "
    timer = _unit("tuxbutler-update.timer")
    assert timer["Timer"]["OnCalendar"] == "daily" and timer["Timer"]["Persistent"] == "true"
    assert timer["Timer"]["RandomizedDelaySec"]
    assert timer["Install"]["WantedBy"] == "timers.target"


def test_install_script_is_shared_and_covers_every_unit():
    inst = (REPO / "dev/install-files.sh").read_text()
    for unit in os.listdir(UNITS):
        assert f"packaging/systemd/{unit}" in inst, unit
    assert "release-signers" in inst and "enable --now tuxbutler-update.timer" in inst
    code = "\n".join(l for l in inst.splitlines() if not l.lstrip().startswith("#"))
    for untouched in ("/var/lib/tuxbutler", "/var/log/tuxbutler", "/etc/tuxbutler/autoupdate", "/home"):
        assert untouched not in code.replace("/var/lib/tuxbutler-", ""), untouched
    setup = (REPO / "dev/vm-setup.sh").read_text()
    assert "sh dev/install-files.sh" in setup and "cp -r src/tuxbutler" not in setup
    gone = (REPO / "dev/uninstall.sh").read_text()
    for unit in os.listdir(UNITS):
        assert f"/etc/systemd/system/{unit}" in gone, unit
    assert "/var/cache/tuxbutler" in gone and "/etc/tuxbutler/release-signers" in gone


def test_shell_scripts_parse():
    for name in ("install-files.sh", "vm-setup.sh", "uninstall.sh", "release.sh"):
        assert subprocess.run(["sh", "-n", str(REPO / "dev" / name)]).returncode == 0, name
