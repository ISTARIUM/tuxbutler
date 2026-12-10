"""Real Unix sockets with real SO_PEERCRED; the test process plays agent or approver."""

import asyncio
import os
import stat

from conftest import APPROVER_GID, FakePolicy, FakeRunner

from tuxbutler.audit import AuditLog
from tuxbutler.broker import Broker
from tuxbutler.brokerd import start_servers
from tuxbutler.client import Client

ME = os.getuid()


def serve(tmp_path, policy, fn):
    async def scenario():
        broker = Broker(AuditLog(str(tmp_path / "audit")), policy, runner=FakeRunner())
        servers = await start_servers(broker, str(tmp_path))
        try:
            return await asyncio.to_thread(fn, str(tmp_path / "broker.sock"),
                                           str(tmp_path / "approve.sock"), broker)
        finally:
            for s in servers:
                s.close()
    return asyncio.run(scenario())


def test_socket_modes(tmp_path):
    def check(bsock, asock, broker):
        return [stat.S_IMODE(os.stat(p).st_mode) for p in (bsock, asock)]
    assert serve(tmp_path, FakePolicy(ME, APPROVER_GID), check) == [0o660, 0o660]


def test_agent_call_roundtrip(tmp_path):
    def flow(bsock, asock, broker):
        with Client(bsock, timeout=5) as c:
            hello = c.hello()
            ok = c.request("call", action="pkg.search", args={"query": "gimp"})
            bad = c.request("call", action="pkg.install", args={"name": "x;id", "source": "apt"})
        return hello, ok, bad
    hello, ok, bad = serve(tmp_path, FakePolicy(ME, APPROVER_GID), flow)
    assert hello["type"] == "hello" and hello["version"] == 1
    assert ok["status"] == "ok" and bad["status"] == "rejected"


def test_agent_uid_is_turned_away_at_approve_socket(tmp_path):
    def flow(bsock, asock, broker):
        with Client(asock, timeout=5) as c:
            return c.request("pending")
    res = serve(tmp_path, FakePolicy(ME, APPROVER_GID), flow)
    assert res["type"] == "error" and res["error"] == "not allowed"
    rec = AuditLog(str(tmp_path / "audit")).tail(1)[0]
    assert rec["action"] == "connect:approve" and rec["status"] == "rejected"


def test_non_agent_is_turned_away_at_broker_socket(tmp_path):
    def flow(bsock, asock, broker):
        with Client(bsock, timeout=5) as c:
            return c.request("call", action="pkg.search", args={"query": "x"})
    res = serve(tmp_path, FakePolicy(ME + 12345, APPROVER_GID), flow)
    assert res["type"] == "error" and res["error"] == "not allowed"


def test_confirm_over_sockets(tmp_path):
    class TwoHats(FakePolicy):
        """Same UID on both sockets: agent on broker.sock, approver on approve.sock."""
        def may_approve(self, peer):
            return peer.uid == ME

    def flow(bsock, asock, broker):
        import threading
        out = {}

        def agent():
            with Client(bsock, timeout=10) as c:
                out["events"] = []
                out["result"] = c.request("call", out["events"].append, action="power.reboot")

        t = threading.Thread(target=agent)
        t.start()
        with Client(asock, timeout=5) as owner:
            for _ in range(200):
                pending = owner.request("pending")["pending"]
                if pending:
                    break
                threading.Event().wait(0.02)
            out["deny"] = owner.request("deny", request=pending[0]["request"])
            out["tail"] = owner.request("audit_tail", n=5)
        t.join(10)
        return out

    out = serve(tmp_path, TwoHats(ME, APPROVER_GID), flow)
    assert out["events"][0]["event"] == "pending"
    assert out["deny"]["status"] == "denied" and out["result"]["status"] == "denied"
    assert [r["status"] for r in out["tail"]["records"]][-2:] == ["pending", "denied"]


def test_garbage_does_not_kill_connection(tmp_path):
    def flow(bsock, asock, broker):
        with Client(bsock, timeout=5) as c:
            c.f.write(b"not json\n")
            c.f.flush()
            err = c.hello()  # first answer is the error for the garbage line
            return err, c.hello()
    err, hello = serve(tmp_path, FakePolicy(ME, APPROVER_GID), flow)
    assert err["type"] == "error" and hello["type"] == "hello"


def test_internal_error_still_gets_an_answer(tmp_path):
    def flow(bsock, asock, broker):
        async def boom(*a, **kw):
            raise RuntimeError("unexpected")
        broker.call = boom
        with Client(bsock, timeout=5) as c:
            return c.request("call", action="pkg.search", args={"query": "gimp"})
    res = serve(tmp_path, FakePolicy(ME, APPROVER_GID), flow)
    assert res["type"] == "error" and res["error"] == "internal error"


def test_owner_reads_and_sets_retention(tmp_path):
    class Owner(FakePolicy):
        def may_approve(self, peer):
            return peer.uid == ME

    def flow(bsock, asock, broker):
        with Client(asock, timeout=5) as c:
            before = c.request("retention")["days"]
            res = c.request("retention_set", days=60)
            bad = c.request("retention_set", days=-1)
        return before, res, bad
    before, res, bad = serve(tmp_path, Owner(-1, APPROVER_GID), flow)
    assert before == 30 and res["status"] == "ok" and res["days"] == 60
    assert bad["status"] == "rejected"
