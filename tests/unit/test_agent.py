"""M2: tool mapping, MCP server, agentd chat socket and the Claude Code backend."""

import asyncio
import io
import json
import os
import re
import stat
import sys

import pytest

from conftest import APPROVER_GID, FakePolicy, FakeRunner

from tuxbutler import agentd, tools
from tuxbutler.actions import ACTIONS
from tuxbutler.agentd import Agent, ClaudeCode, listen_socket, serve
from tuxbutler.audit import AuditLog
from tuxbutler.broker import Broker
from tuxbutler.brokerd import start_servers
from tuxbutler.butler import ACTIONS as USER_ACTIONS
from tuxbutler.chat import plain, show
from tuxbutler.client import Client
from tuxbutler.mcp import Server

ME = os.getuid()


class Approver(FakePolicy):
    """The test process is in the owner group."""

    def groups_of(self, uid):
        return [APPROVER_GID] if uid == ME else []


# --- tools --------------------------------------------------------------------
def test_every_action_is_a_described_tool():
    listed = {t["name"]: t for t in tools.tool_list()}
    assert set(listed) == {tools.tool_name(n) for n in [*ACTIONS, "audit.retention", *USER_ACTIONS]}
    for name, t in listed.items():
        assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name)
        assert t["description"] and t["inputSchema"]["additionalProperties"] is False
        assert tools.action_for(name) is not None


def test_tool_schema_and_tier_note():
    t = {t["name"]: t for t in tools.tool_list()}
    assert t["log_system"]["inputSchema"]["properties"]["lines"]["type"] == "integer"
    assert t["pkg_install"]["inputSchema"]["properties"]["source"]["enum"] == ["apt", "flatpak", "snap"]
    assert t["pkg_install"]["inputSchema"]["required"] == ["name", "source"]
    assert "approves" in t["power_reboot"]["description"]
    assert "approves" in t["pkg_remove"]["description"]  # removal tier depends on args
    assert "approves" not in t["pkg_search"]["description"]


# --- MCP server ---------------------------------------------------------------
def _rpc(server, *msgs):
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(m) + "\n" for m in msgs) + "garbage\n"), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_mcp_handshake_and_list(tmp_path):
    replies = _rpc(Server(str(tmp_path / "none.sock")),
                   {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26"}},
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                   {"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
    assert [r.get("id") for r in replies] == [1, 2, 3, None]
    assert replies[0]["result"]["protocolVersion"] == "2025-03-26"
    assert len(replies[1]["result"]["tools"]) == len(ACTIONS) + 1 + len(USER_ACTIONS)
    assert replies[2]["error"]["code"] == -32601
    assert replies[3]["error"]["code"] == -32700


def test_mcp_without_broker_reports_error(tmp_path):
    res = Server(str(tmp_path / "none.sock")).call_tool("pkg_search", {"query": "gimp"})
    assert res["isError"] and "broker not reachable" in res["content"][0]["text"]
    assert Server(str(tmp_path / "x")).call_tool("rm_rf", {})["isError"]


def test_mcp_calls_go_through_the_broker(tmp_path):
    runner = FakeRunner(output="gimp 2.10")

    async def scenario():
        broker = Broker(AuditLog(str(tmp_path / "audit")), FakePolicy(ME, APPROVER_GID), runner=runner)
        servers = await start_servers(broker, str(tmp_path))
        try:
            srv = Server(str(tmp_path / "broker.sock"))
            ok = await asyncio.to_thread(srv.call_tool, "pkg_search", {"query": "gimp"})
            bad = await asyncio.to_thread(srv.call_tool, "pkg_search", {"query": "-o x"})
            return ok, bad, broker.audit.tail(10)
        finally:
            for s in servers:
                s.close()

    ok, bad, records = asyncio.run(scenario())
    assert not ok["isError"] and "gimp 2.10" in ok["content"][0]["text"]
    assert bad["isError"] and "rejected" in bad["content"][0]["text"]
    assert {r["action"] for r in records} == {"pkg.search"}


# --- agentd -------------------------------------------------------------------
class FakeBackend:
    name = "fake"

    def __init__(self, delay=0.0):
        self.calls, self.delay, self.cancelled = [], delay, False

    async def status(self):
        return {"installed": True, "logged_in": True}

    async def turn(self, text, session, emit):
        self.calls.append((text, session))
        await emit({"event": "tool", "tool": "mcp__tuxbutler__pkg_search", "input": {"query": text}})
        try:
            await asyncio.sleep(self.delay)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        await emit({"event": "text", "text": f"echo {text}"})
        return f"s{len(self.calls)}"


def run_agent(tmp_path, policy, fn, backend=None):
    backend = backend or FakeBackend()
    path = str(tmp_path / "chat.sock")

    async def scenario():
        agent = Agent(backend, policy, str(tmp_path))
        server = await serve(agent, listen_socket(path))
        try:
            return await asyncio.to_thread(fn, path, agent)
        finally:
            server.close()
    return asyncio.run(scenario()), backend


def test_chat_streams_and_resumes_per_owner(tmp_path):
    def flow(path, agent):
        events = []
        with Client(path, timeout=5) as c:
            hello = c.hello()
            st = c.request("status")
            r1 = c.request("chat", on_event=events.append, text="hi")
            r2 = c.request("chat", text="again")
            c.request("new")
            r3 = c.request("chat", text="fresh")
        return hello, st, r1, r2, r3, events

    (hello, st, r1, r2, r3, events), backend = run_agent(tmp_path, Approver(ME + 1, APPROVER_GID), flow)
    assert hello["server"] == "tuxbutler-agentd" and st["logged_in"]
    assert [r["status"] for r in (r1, r2, r3)] == ["ok"] * 3
    assert [e["event"] for e in events] == ["tool", "text"] and events[1]["text"] == "echo hi"
    assert backend.calls == [("hi", None), ("again", "s1"), ("fresh", None)]
    saved = json.load(open(tmp_path / "sessions.json"))
    assert saved == {str(ME): "s3"}
    assert stat.S_IMODE(os.stat(tmp_path / "sessions.json").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / "chat.sock").st_mode) == 0o660


def test_chat_refuses_strangers_and_the_agent(tmp_path):
    def flow(path, agent):
        with Client(path, timeout=5) as c:
            return c.hello()

    class Stranger(FakePolicy):
        def groups_of(self, uid):
            return []

    stranger, _ = run_agent(tmp_path, Stranger(ME + 1, APPROVER_GID), flow)
    assert stranger["type"] == "error" and stranger["error"] == "not allowed"
    (tmp_path / "chat.sock").unlink()
    agent_self, _ = run_agent(tmp_path, Approver(ME, APPROVER_GID), flow)
    assert agent_self["type"] == "error"


def test_chat_rejects_bad_text(tmp_path):
    def flow(path, agent):
        with Client(path, timeout=5) as c:
            return [c.request("chat", text=t) for t in ("", "x" * (agentd.MAX_TEXT + 1))] + \
                   [c.request("chat", text=5), c.request("bogus")]

    res, backend = run_agent(tmp_path, Approver(ME + 1, APPROVER_GID), flow)
    assert all(r["type"] == "error" for r in res) and backend.calls == []


def test_second_chat_is_busy_and_disconnect_cancels(tmp_path):
    def flow(path, agent):
        import socket
        import time
        c1 = Client(path, timeout=5)
        c1.f.write(b'{"id":1,"type":"chat","text":"long"}\n')
        c1.f.flush()
        time.sleep(0.3)
        with Client(path, timeout=5) as c2:
            busy = c2.request("chat", text="me too")
        c1.sock.shutdown(socket.SHUT_WR)  # what Ctrl-C in `tuxbutler chat` does
        time.sleep(0.3)
        c1.close()
        agent.backend.delay = 0
        with Client(path, timeout=5) as c3:
            after = c3.request("chat", text="next")
        return busy, after

    (busy, after), backend = run_agent(tmp_path, Approver(ME + 1, APPROVER_GID), flow,
                                       FakeBackend(delay=30))
    assert busy["status"] == "busy"
    assert backend.cancelled
    assert after["status"] == "ok"
    # The turn after Ctrl-C carries the note once, so the agent does not redo the change.
    assert backend.calls[-1][0] == agentd.STOPPED_NOTE + "next"


def test_note_after_cancel_is_sent_once(tmp_path):
    def flow(path, agent):
        import socket
        import time
        c1 = Client(path, timeout=5)
        c1.f.write(b'{"id":1,"type":"chat","text":"remove gimp"}\n')
        c1.f.flush()
        time.sleep(0.3)
        c1.sock.shutdown(socket.SHUT_WR)
        time.sleep(0.3)
        c1.close()
        agent.backend.delay = 0
        with Client(path, timeout=5) as c2:
            c2.request("chat", text="status")
            c2.request("chat", text="thanks")
        return agent.stopped

    stopped, backend = run_agent(tmp_path, Approver(ME + 1, APPROVER_GID), flow,
                                 FakeBackend(delay=30))
    texts = [t for t, _ in backend.calls]
    assert texts == ["remove gimp", agentd.STOPPED_NOTE + "status", "thanks"]
    assert stopped == set()


# --- Claude Code backend ---------------------------------------------------------
FAKE_CLAUDE = r'''#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:2] == ["auth", "status"]:
    print(json.dumps({"loggedIn": True})); sys.exit(0)
prompt = sys.stdin.read()
open(sys.argv[0] + ".args", "w").write(json.dumps(args))
def out(o): print(json.dumps(o), flush=True)
out({"type": "system", "subtype": "init", "session_id": "abc"})
if prompt == "crash":
    print("boom", file=sys.stderr); sys.exit(3)
if prompt == "noisy":  # more than a pipe buffer on stderr before the answer
    sys.stderr.write("x" * 300000); sys.stderr.flush()
out({"type": "assistant", "message": {"content": [
    {"type": "tool_use", "name": "mcp__tuxbutler__disk_usage", "input": {}},
    {"type": "text", "text": "Plenty of space."}]}})
print("not json")
out({"type": "result", "subtype": "success", "is_error": prompt == "fail",
     "result": "Not logged in", "session_id": "abc"})
'''


def fake_claude(tmp_path):
    p = tmp_path / "claude"
    p.write_text(FAKE_CLAUDE.replace("/usr/bin/env python3", sys.executable))
    p.chmod(0o755)
    return ClaudeCode(str(p), str(tmp_path), mcp_bin="/x/tuxbutler-mcp", model="sonnet")


def _turn(backend, text, session=None):
    events = []

    async def emit(ev):
        events.append(ev)
    return asyncio.run(backend.turn(text, session, emit)), events


def test_claude_turn_parses_stream(tmp_path):
    b = fake_claude(tmp_path)
    session, events = _turn(b, "disk?", "prev")
    assert session == "abc"
    assert events == [{"event": "tool", "tool": "mcp__tuxbutler__disk_usage", "input": {}},
                      {"event": "text", "text": "Plenty of space."}]
    args = json.loads((tmp_path / "claude.args").read_text())
    assert args[args.index("--resume") + 1] == "prev" and "--strict-mcp-config" in args
    assert args[args.index("--model") + 1] == "sonnet"
    tools_given = args[args.index("--tools") + 1:args.index("--allowedTools")]
    assert not {"Edit", "Write", "NotebookEdit"} & set(tools_given)
    mcp = json.loads(args[args.index("--mcp-config") + 1])
    assert mcp == {"mcpServers": {"tuxbutler": {"command": "/x/tuxbutler-mcp", "args": []}}}


def test_claude_turn_errors_reach_the_user(tmp_path):
    b = fake_claude(tmp_path)
    _, events = _turn(b, "fail")
    assert events[-1] == {"event": "error", "text": "Not logged in"}
    _, events = _turn(b, "crash")
    assert events[-1]["event"] == "error" and "exit 3" in events[-1]["text"] and "boom" in events[-1]["text"]


def test_claude_stderr_is_drained_while_stdout_runs(tmp_path):
    b = fake_claude(tmp_path)
    events = []

    async def emit(ev):
        events.append(ev)

    async def go():
        return await asyncio.wait_for(b.turn("noisy", None, emit), 10)  # hangs if stderr waits
    assert asyncio.run(go()) == "abc"
    assert {"event": "text", "text": "Plenty of space."} in events


def test_kill_escalates_to_sigkill(tmp_path):
    import signal

    async def go():
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                                  "print('ready', flush=True); time.sleep(30)",
            stdout=asyncio.subprocess.PIPE, start_new_session=True)
        await proc.stdout.readline()
        agentd._kill(proc, grace=0.2)
        return await asyncio.wait_for(proc.wait(), 5)
    assert asyncio.run(go()) == -signal.SIGKILL


@pytest.mark.parametrize("line,held", [
    (b'{"id":2,"type":"chat","text":"next"}\n', True),
    (b'{"id":3,"type":"butler_result","call":"c1","result":{"status":"ok"}}\n', False)])
def test_line_read_as_the_turn_ends_is_not_lost(tmp_path, line, held):
    from tuxbutler.peer import Peer

    async def go():
        loop = asyncio.get_running_loop()
        turn_end, line_in = loop.create_future(), loop.create_future()

        class Backend(FakeBackend):
            async def turn(self, text, session, emit):
                await turn_end
                return "s1"

        class Reader:
            async def readline(self):
                return await line_in

        async def send(msg):
            pass

        agent = Agent(Backend(), Approver(ME + 1, APPROVER_GID), str(tmp_path))
        lines = agentd._Lines(Reader())

        def both():  # one callback: both finish in the same wake-up of the turn loop
            turn_end.set_result(None)
            line_in.set_result(line)
        loop.call_later(0.05, both)
        res = await agent._turn(Peer(1, ME, ME), 1, "hi", lines, send)
        return res, lines.held
    res, kept = asyncio.run(go())
    assert res == {"type": "result", "status": "ok"}
    assert kept == ([line] if held else [])


def test_claude_status(tmp_path):
    assert asyncio.run(fake_claude(tmp_path).status()) == {"installed": True, "logged_in": True}
    missing = ClaudeCode(str(tmp_path / "nope"), str(tmp_path))
    assert asyncio.run(missing.status()) == {"installed": False, "logged_in": False}


def test_chat_display(capsys):
    show({"event": "tool", "tool": "mcp__tuxbutler__pkg_install", "input": {"name": "gimp"}})
    show({"event": "tool", "tool": "Bash", "input": {"command": "uname -a"}})
    show({"event": "text", "text": "Done."})
    out = capsys.readouterr().out
    assert "pkg_install" in out and "mcp__" not in out and "shell: uname -a" in out and "Done." in out


def test_chat_asks_the_owner_for_pending_approvals(tmp_path, monkeypatch):
    from conftest import AGENT
    from tuxbutler.chat import Approvals
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "j")

    async def scenario():
        broker = Broker(AuditLog(str(tmp_path / "audit")), Approver(AGENT.uid, APPROVER_GID),
                        runner=FakeRunner())
        servers = await start_servers(broker, str(tmp_path))
        try:
            call = asyncio.create_task(broker.call(AGENT, "hw.driver_install", {}))
            while not broker.pending:
                await asyncio.sleep(0.01)
            ap = Approvals(str(tmp_path / "approve.sock"))
            await asyncio.to_thread(ap.check)
            await asyncio.to_thread(ap.check)  # asked once only
            return await asyncio.wait_for(call, 5)
        finally:
            for s in servers:
                s.close()

    assert asyncio.run(scenario())["status"] == "ok"
    assert len(asked) == 1


def test_backend_disables_auto_memory_and_markdown():
    from tuxbutler.agentd import SYSTEM_PROMPT, ClaudeCode
    assert ClaudeCode("/x/claude", "/w").env()["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert "no Markdown" in SYSTEM_PROMPT and "Offer a pending change once" in SYSTEM_PROMPT
    assert "tuxbutler log" in SYSTEM_PROMPT and "tuxbutler-brokerd" in SYSTEM_PROMPT


def test_chat_strips_markdown_the_model_slips_in():
    # Laptop round 2: the prompt forbade Markdown, the model still sent it.
    text = "## Programme\n- **libwoff1** ist *weg*\n```\nsudo ls /x\n```\nTippen Sie `tuxbutler log`.\n2 * 3 = 6"
    out = plain(text)
    assert "**" not in out and "`" not in out and "#" not in out
    assert "libwoff1" in out and "weg" in out and "sudo ls /x" in out and "tuxbutler log" in out
    assert "2 * 3 = 6" in out


# --- butler routing (owner-account actions) ---------------------------------------------
class OwnerAndAgent(Approver):
    """The test process plays both the owner's chat and the agent's MCP server."""

    def may_call(self, peer):
        return peer.uid == ME


GET = {"schema": "org.gnome.desktop.interface", "key": "color-scheme"}


class ButlerBackend(FakeBackend):
    """A turn whose model calls one user_* tool through the real MCP server."""

    def __init__(self, sock):
        super().__init__()
        self.sock, self.results = sock, []

    async def turn(self, text, session, emit):
        self.calls.append((text, session))
        srv = Server("/nonexistent/broker.sock", self.sock)
        self.results.append(await asyncio.to_thread(srv.call_tool, "user_setting_get", GET))
        return "s1"


def run_butler(tmp_path, fn, backend_for=None, policy=None):
    chat_path, butler_path = str(tmp_path / "chat.sock"), str(tmp_path / "butler.sock")
    backend = (backend_for or ButlerBackend)(butler_path)

    async def scenario():
        agent = Agent(backend, policy or OwnerAndAgent(ME + 1, APPROVER_GID), str(tmp_path))
        servers = [await serve(agent, listen_socket(chat_path)),
                   await agentd.serve_butler(agent, butler_path)]
        try:
            return await asyncio.to_thread(fn, chat_path, butler_path, agent)
        finally:
            for s in servers:
                s.close()
    return asyncio.run(scenario()), backend


def test_butler_call_goes_to_the_running_chat_and_back(tmp_path):
    def flow(chat_path, butler_path, agent):
        seen = []
        with Client(chat_path, timeout=5) as c:
            def on_event(ev):
                seen.append(ev)
                # A stray answer first: must neither cancel the turn nor resolve the call.
                c.send("butler_result", call="0000", result={"status": "ok", "output": "wrong"})
                c.send("butler_result", call=ev["call"], result={"status": "ok", "output": "'prefer-dark'"})
            res = c.request("chat", on_event=on_event, text="dark mode?")
        return seen, res

    (seen, res), backend = run_butler(tmp_path, flow)
    assert res["status"] == "ok" and not backend.cancelled
    ev = seen[0]
    assert ev["event"] == "butler" and ev["action"] == "user.setting_get" and ev["args"] == GET
    assert ev["id"] == 1 and re.fullmatch(r"[0-9a-f]{16}", ev["call"])
    assert backend.results[0] == {"content": [{"type": "text", "text": "'prefer-dark'"}], "isError": False}
    assert stat.S_IMODE(os.stat(tmp_path / "butler.sock").st_mode) == 0o600


def test_butler_call_without_a_turn(tmp_path):
    def flow(chat_path, butler_path, agent):
        with Client(butler_path, timeout=5) as c:
            return (c.request("call", action="user.setting_get", args=GET),
                    c.request("call", action="pkg.install", args={}),
                    c.request("chat", text="hi"))

    (none, unknown, wrong_type), backend = run_butler(tmp_path, flow)
    assert none["status"] == "error" and none["error"] == "no owner chat is open"
    assert unknown["status"] == "rejected"
    assert wrong_type["type"] == "error" and backend.calls == []


def test_butler_socket_refuses_others(tmp_path):
    def flow(chat_path, butler_path, agent):
        with Client(butler_path, timeout=5) as c:
            return c.request("call", action="user.setting_get", args=GET)

    res, _ = run_butler(tmp_path, flow, policy=Approver(ME + 1, APPROVER_GID))
    assert res["type"] == "error" and res["error"] == "not allowed"


def test_cancelled_turn_fails_pending_butler_calls(tmp_path):
    out = {}

    class Waiting(FakeBackend):
        def __init__(self, sock):
            super().__init__(delay=30)

    def flow(chat_path, butler_path, agent):
        import socket
        import threading
        c = Client(chat_path, timeout=5)
        c.send("chat", text="wallpaper")
        time_left = 50
        while agent.current is None and time_left:
            threading.Event().wait(0.05)
            time_left -= 1
        srv = Server("/nonexistent/broker.sock", butler_path)
        t = threading.Thread(target=lambda: out.update(r=srv.call_tool("user_setting_get", GET)))
        t.start()
        ev = {}
        while ev.get("event") != "butler":  # skip the tool event; then Ctrl-C instead of answering
            ev = json.loads(c.f.readline())
        c.sock.shutdown(socket.SHUT_WR)
        t.join(5)
        c.close()
        return ev

    ev, backend = run_butler(tmp_path, flow, backend_for=Waiting)
    assert ev["event"] == "butler" and backend.cancelled
    assert out["r"]["isError"] and "cancelled" in out["r"]["content"][0]["text"]


def test_backend_tells_mcp_where_the_butler_socket_is():
    env = ClaudeCode("/x/claude", "/w", butler_sock="/s/butler.sock").env()
    assert env["TUXBUTLER_BUTLER_SOCK"] == "/s/butler.sock"
    assert ClaudeCode("/x/claude", "/w").env()["TUXBUTLER_BUTLER_SOCK"] == "/var/lib/tuxbutler/butler.sock"
    from tuxbutler.agentd import SYSTEM_PROMPT
    assert "user_session_info" in SYSTEM_PROMPT and "off limits for good" in SYSTEM_PROMPT


def test_rl_prompt_hides_ansi_from_readline():
    # Unmarked ANSI codes make readline miscount the prompt width: long input
    # then wraps onto the same line instead of the next one (laptop round 3).
    from tuxbutler import chat
    p = chat.rl_prompt("\033[1myou>\033[0m ")
    assert p == "\001\033[1m\002you>\001\033[0m\002 "
    assert chat.rl_prompt("plain> ") == "plain> "
    assert "\n" not in p
