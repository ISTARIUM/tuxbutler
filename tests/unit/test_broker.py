"""Broker core: spec §14 tests 2 and 3 at unit level (real sockets: tests/security)."""

import asyncio
import json
import os
from datetime import date

from conftest import AGENT, OWNER, ROOT, STRANGER, FakeRunner, run

from tuxbutler.actions import Action, Step
from tuxbutler.audit import AuditLog
from tuxbutler.broker import Broker
from tuxbutler.executor import Runner, execute, scrub
from tuxbutler.settings import Settings


def statuses(audit, rid=None):
    return [r["status"] for r in audit.tail(500) if rid is None or r["rid"] == rid]


def test_read_action_runs_and_is_logged(make_broker, audit, runner):
    res = run(make_broker().call(AGENT, "pkg.search", {"query": "gimp"}))
    assert res["status"] == "ok"
    assert runner.calls[0] == ("apt-cache", "search", "--names-only", "gimp")
    assert statuses(audit, res["request"]) == ["ok"]


def test_change_action_logs_running_then_result(make_broker, audit, runner):
    res = run(make_broker().call(AGENT, "pkg.install", {"name": "vlc", "source": "apt"}))
    assert res["status"] == "ok"
    recs = [r for r in audit.tail(10) if r["rid"] == res["request"]]
    assert [r["status"] for r in recs] == ["running", "ok"]
    assert recs[1]["exit"] == 0 and recs[1]["tier"] == "change" and "snapshot" in recs[1]


def test_unknown_action_rejected_and_logged(make_broker, audit, runner):
    res = run(make_broker().call(AGENT, "shell.exec", {"cmd": "cat /home/anna/x"}))
    assert res["status"] == "rejected"
    assert runner.calls == []
    rec = audit.tail(1)[0]
    assert rec["status"] == "rejected" and rec["reason"] == "unknown action"


def test_shell_string_argument_rejected_and_logged(make_broker, audit, runner):
    res = run(make_broker().call(AGENT, "pkg.install", {"name": "vlc; rm -rf /", "source": "apt"}))
    assert res["status"] == "rejected"
    assert runner.calls == []
    assert audit.tail(1)[0]["status"] == "rejected"


def test_non_string_action_name_rejected(make_broker, runner):
    assert run(make_broker().call(AGENT, ["pkg.search"], {}))["status"] == "rejected"
    assert runner.calls == []


def test_protected_unit_is_never(make_broker, audit, runner):
    res = run(make_broker().call(AGENT, "svc.stop", {"unit": "tuxbutler-brokerd"}))
    assert res["status"] == "rejected" and res["error"] == "protected"
    assert runner.calls == []


def test_only_agent_and_root_may_call(make_broker, runner):
    assert run(make_broker().call(OWNER, "pkg.search", {"query": "x"}))["status"] == "rejected"
    assert run(make_broker().call(STRANGER, "pkg.search", {"query": "x"}))["status"] == "rejected"
    assert run(make_broker().call(ROOT, "pkg.search", {"query": "x"}))["status"] == "ok"


def _confirm_flow(make_broker, decide_peer, approve=True, ttl=5):
    async def scenario():
        broker = make_broker(confirm_ttl=ttl)
        events = []

        async def emit(ev):
            events.append(ev)

        task = asyncio.create_task(broker.call(AGENT, "pkg.autoremove", {}, emit))
        while not events:
            await asyncio.sleep(0.01)
        rid = events[0]["request"]
        assert broker.list_pending()[0]["action"] == "pkg.autoremove"
        decision = broker.decide(decide_peer, rid, approve) if decide_peer else None
        done, _ = await asyncio.wait({task}, timeout=1)
        if done:
            result = task.result()
        else:
            broker.decide(ROOT, rid, False)
            result = await task
            result["timed_out"] = True
        return decision, result
    return run(scenario())


def test_confirm_waits_for_owner_approval(make_broker, audit, runner):
    decision, result = _confirm_flow(make_broker, OWNER)
    assert decision["status"] == "approved"
    assert result["status"] == "ok" and runner.calls
    recs = [r for r in audit.tail(10) if r["rid"] == result["request"]]
    assert [r["status"] for r in recs] == ["pending", "approved", "running", "ok"]
    assert recs[-1]["approver"] == "owner"


def test_agent_cannot_approve_itself(make_broker, audit, runner):
    decision, result = _confirm_flow(make_broker, AGENT)
    assert decision["status"] == "rejected"
    assert result.get("timed_out") and result["status"] == "denied"
    assert runner.calls == []


def test_stranger_cannot_approve(make_broker, runner):
    decision, result = _confirm_flow(make_broker, STRANGER)
    assert decision["status"] == "rejected" and runner.calls == []


def test_deny_does_not_execute(make_broker, audit, runner):
    decision, result = _confirm_flow(make_broker, OWNER, approve=False)
    assert result["status"] == "denied" and runner.calls == []
    assert "running" not in statuses(audit, result["request"])


def test_confirm_expires(make_broker, audit, runner):
    decision, result = _confirm_flow(make_broker, None, ttl=0.1)
    assert result["status"] == "expired" and runner.calls == []
    assert statuses(audit, result["request"])[-1] == "expired"


def test_double_decision_is_ignored(make_broker):
    async def scenario():
        broker = make_broker()
        events = []

        async def emit(ev):
            events.append(ev)
        task = asyncio.create_task(broker.call(AGENT, "pkg.autoremove", {}, emit))
        while not events:
            await asyncio.sleep(0.01)
        rid = events[0]["request"]
        first = broker.decide(OWNER, rid, False)
        second = broker.decide(OWNER, rid, True)
        return first, second, await task
    first, second, result = run(scenario())
    assert first["status"] == "denied" and second["status"] == "unknown"
    assert result["status"] == "denied"


def test_change_stops_at_first_failure_read_continues():
    a_change = Action("t.c", "change", lambda a: [Step(("a",)), Step(("b",))])
    a_read = Action("t.r", "read", lambda a: [Step(("a",)), Step(("b",))])
    r = FakeRunner(exit=3)
    assert execute(a_change, {}, "change", r).exit == 3 and len(r.calls) == 1
    r = FakeRunner(exit=3)
    assert execute(a_read, {}, "read", r).exit == 3 and len(r.calls) == 2


def test_optional_missing_tool_is_skipped():
    a = Action("t", "read", lambda a: [Step(("snap", "list"), optional=True)])
    res = execute(a, {}, "read", FakeRunner(missing={"snap"}))
    assert res.exit == 0 and "skipped" in res.output


def test_output_is_scrubbed():
    assert scrub("error in /home/anna/.config/x and /run/user/1000/bus") == \
        "error in /home/<redacted> and /run/user/<redacted>"
    a = Action("t", "read", lambda a: [Step(("x",))])
    out = execute(a, {}, "read", FakeRunner(output="less /home/anna/Finanzen/steuer2026.pdf")).output
    assert "anna" not in out and "Finanzen" not in out and "steuer" not in out


def test_real_runner_env_and_timeout():
    r = Runner()
    res = r.run(("env",), 5)
    assert res.exit == 0 and "HOME=" not in res.output and "DEBIAN_FRONTEND=noninteractive" in res.output
    assert r.run(("sleep", "5"), 1).exit == 124
    assert r.run(("definitely-not-a-tool",), 1).exit is None


def test_audit_is_jsonl_append(tmp_path):
    log = AuditLog(str(tmp_path / "a"))
    for i in range(3):
        log.write({"n": i})
    assert [r["n"] for r in log.tail(2)] == [1, 2]
    assert all("ts" in r for r in log.tail(3))


def test_audit_day_files_are_root_only(tmp_path):
    log = AuditLog(str(tmp_path / "a"))
    log.write({"n": 1})  # +a needs CAP_LINUX_IMMUTABLE; unprivileged it only warns
    [(_, path)] = log.days()
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_audit_survives_broken_unicode(tmp_path):
    log = AuditLog(str(tmp_path / "a"))
    log.write({"args": "x\ud800y"})
    assert log.tail(1)[0]["args"] == "x\ud800y"


def _day_files(tmp_path, days):
    log = AuditLog(str(tmp_path / "a"))
    os.makedirs(log.dir)
    for d in days:
        with open(log.path_for(date(2026, 12, d)), "w") as f:
            f.write(json.dumps({"day": d}) + "\n")
    return log


def test_audit_tail_reads_across_days(tmp_path):
    log = _day_files(tmp_path, [1, 2, 3])
    assert [r["day"] for r in log.tail(2)] == [2, 3]
    assert [r["day"] for r in log.tail(10)] == [1, 2, 3]


def test_audit_purge_keeps_retention_window(tmp_path):
    log = _day_files(tmp_path, [1, 8, 9, 10])
    removed = log.purge(3, today=date(2026, 12, 10))
    assert removed == ["audit-2026-12-01.jsonl"]
    assert [d.day for d, _ in log.days()] == [8, 9, 10]


# --- review 2026-12-10: robustness ------------------------------------------------

def test_retention_defaults_to_30_and_agent_change_needs_approval(make_broker, audit, runner):
    async def go():
        b = make_broker()
        assert b.settings.retention_days == 30
        task = asyncio.create_task(b.call(AGENT, "audit.retention", {"days": 7}))
        await asyncio.sleep(0.05)
        assert b.settings.retention_days == 30  # nothing happens before the owner says yes
        [p] = b.list_pending()
        b.decide(OWNER, p["request"], True)
        return b, await task
    b, res = run(go())
    assert res["status"] == "ok" and b.settings.retention_days == 7


def test_owner_sets_retention_directly_and_it_is_logged(make_broker, audit):
    b = make_broker()
    assert b.owner_set_retention(OWNER, 90)["status"] == "ok"
    assert b.settings.retention_days == 90
    assert audit.tail(1)[0]["action"] == "audit.retention"
    assert b.owner_set_retention(AGENT, 1)["status"] == "rejected"
    assert b.owner_set_retention(OWNER, 0)["status"] == "rejected"
    assert b.settings.retention_days == 90


def test_settings_persist(tmp_path):
    path = str(tmp_path / "settings.json")
    Settings(path).set_retention_days(14)
    assert Settings(path).retention_days == 14


def test_flood_of_confirm_requests_is_capped(make_broker, audit, runner):
    async def go():
        b = make_broker(max_pending=2)
        tasks = [asyncio.create_task(b.call(AGENT, "power.reboot", {})) for _ in range(2)]
        await asyncio.sleep(0.05)
        third = await b.call(AGENT, "power.reboot", {})
        for p in b.list_pending():
            b.decide(OWNER, p["request"], False)
        await asyncio.gather(*tasks)
        return third
    third = run(go())
    assert third["status"] == "rejected" and "too many" in third["error"]
    assert runner.calls == []


def test_unexpected_error_still_answers_and_closes_the_record(make_broker, audit):
    class Boom:
        def run(self, argv, timeout):
            raise OSError("disk full")
    b = make_broker()
    b.runner = Boom()
    res = run(b.call(AGENT, "disk.clean_caches", {}))
    assert res["status"] == "error"
    assert statuses(audit, res["request"]) == ["running", "error"]


def test_approval_is_rechecked_when_state_changed(make_broker, audit, runner, system):
    async def go():
        b = make_broker()
        task = asyncio.create_task(b.call(AGENT, "pkg.autoremove", {}))
        await asyncio.sleep(0.05)
        system.autoremove = ["linux-image-6.8.0-1-generic", "vlc"]  # plan grew while waiting
        [p] = b.list_pending()
        b.decide(OWNER, p["request"], True)
        return await task
    res = run(go())
    assert res["status"] == "rejected" and "state changed" in res["error"]
    assert runner.calls == []


def test_stale_approval_does_not_run(make_broker, audit, runner):
    clock = [1000.0]

    async def go():
        b = make_broker()
        b.clock = lambda: clock[0]
        await b._change_lock.acquire()  # an upgrade is running
        task = asyncio.create_task(b.call(AGENT, "power.reboot", {}))
        await asyncio.sleep(0.05)
        [p] = b.list_pending()
        b.decide(OWNER, p["request"], True)
        await asyncio.sleep(0.05)
        clock[0] += b.ttl + 1  # the upgrade took longer than the approval is good for
        b._change_lock.release()
        return await task
    res = run(go())
    assert res["status"] == "expired" and runner.calls == []
