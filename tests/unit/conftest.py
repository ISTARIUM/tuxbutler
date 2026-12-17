import asyncio

import pytest

from tuxbutler import actions
from tuxbutler.audit import AuditLog
from tuxbutler.broker import Broker
from tuxbutler.executor import StepResult
from tuxbutler.peer import Peer, Policy

AGENT_UID, OWNER_UID, STRANGER_UID, APPROVER_GID = 990, 1000, 1001, 980
AGENT = Peer(pid=4000, uid=AGENT_UID, gid=AGENT_UID)
OWNER = Peer(pid=4001, uid=OWNER_UID, gid=OWNER_UID)
STRANGER = Peer(pid=4002, uid=STRANGER_UID, gid=STRANGER_UID)
ROOT = Peer(pid=1, uid=0, gid=0)


class FakePolicy(Policy):
    def groups_of(self, uid):
        return [APPROVER_GID] if uid == OWNER_UID else []

    def name_of(self, peer):
        return {OWNER_UID: "owner", 0: "root", AGENT_UID: "tuxbutler"}.get(peer.uid, str(peer.uid))


class FakeRunner:
    def __init__(self, exit=0, output="done", missing=()):
        self.calls, self.exit, self.output, self.missing = [], exit, output, set(missing)

    def run(self, argv, timeout):
        self.calls.append(argv)
        if argv[0] in self.missing:
            return StepResult(None, "not installed")
        return StepResult(self.exit, self.output)


class FakeSystem:
    """Answers the broker's read-only lookups (systemctl show, apt-cache, dpkg-query, apt-get -s)."""

    def __init__(self):
        self.unit_ids = {}  # requested name -> canonical id
        self.available = {"vlc", "g++", "gimp", "libreoffice", "auditd"}
        self.installed = {"vlc", "gimp", "libaudit1", "auditd"}
        self.removal = {}  # package -> extra packages apt would remove with it
        self.autoremove = ["linux-image-6.8.0-1-generic"]
        self.flatpaks = set()  # installed system-wide flatpak apps
        self.remotes = {"flathub": "https://dl.flathub.org/repo/"}  # flatpak remote -> URL
        self.lspci = ""
        self.queries = []

    def __call__(self, argv):
        self.queries.append(tuple(argv))
        if argv[:2] == ["systemctl", "show"]:
            return self.unit_ids.get(argv[-1], argv[-1]) + "\n"
        if argv[:2] == ["apt-cache", "pkgnames"]:
            return "".join(f"{p}\n" for p in sorted(self.available) if p.startswith(argv[2]))
        if argv[:2] == ["dpkg-query", "-W"]:
            n = argv[-1]
            return f"{n}\tii \n" if n in self.installed else ""
        if argv[:2] == ["apt-get", "-s"]:
            verb, names = argv[3], argv[4:]
            if verb == "autoremove":
                gone = self.autoremove
            else:
                gone = [n for n in names if n in self.installed]
                gone += [x for n in gone for x in self.removal.get(n, [])]
            tag = "Purg" if verb == "purge" else "Remv"
            return "".join(f"{tag} {p} [1.0]\n" for p in gone)
        if argv[:2] == ["flatpak", "list"]:
            return "".join(f"{a}\n" for a in sorted(self.flatpaks))
        if argv[:2] == ["flatpak", "remotes"]:
            return "".join(f"{r}\t{u}\n" for r, u in sorted(self.remotes.items()))
        if argv == ["lspci"]:
            return self.lspci
        return ""


@pytest.fixture(autouse=True)
def system(monkeypatch):
    fake = FakeSystem()
    monkeypatch.setattr(actions, "system_query", fake)
    return fake


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / "audit"))


@pytest.fixture
def runner():
    return FakeRunner()


@pytest.fixture
def make_broker(audit, runner):
    def make(**kw):
        return Broker(audit, FakePolicy(AGENT_UID, APPROVER_GID), runner=runner, **kw)
    return make


def run(coro):
    return asyncio.run(coro)
