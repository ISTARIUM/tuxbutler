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


@pytest.fixture(autouse=True)
def no_systemctl(monkeypatch):
    monkeypatch.setattr(actions, "unit_aliases", lambda unit: {unit})


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.jsonl"))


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
