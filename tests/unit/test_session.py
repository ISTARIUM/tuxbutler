"""The GUI-free owner session (session.py) behind `tuxbutler chat` and `tuxbutler-app`,
plus the app's pure display helpers. Sockets are small scripted fakes in threads; the
stop test runs against the real agentd with a fake backend."""

import re
import json
import os
import socket
import threading
import time
from concurrent.futures import Future

import pytest
from test_agent import Approver, FakeBackend, run_agent

from tuxbutler.butler import APPROVE, APPROVE_DIFF, READ, Rejected, Request
from tuxbutler.display import audit_line, link_markup, plain_text, tool_line
from tuxbutler.protocol import encode
from tuxbutler.session import UI, Prompt, Session, resolve, set_result, should_notify


# --- fakes ------------------------------------------------------------------------------
class Recorder(UI):
    """Records every callback; answers questions from a list (bool, None or Future)."""

    def __init__(self, answers=()):
        self.answers, self.log, self.prompts = list(answers), [], []

    def text(self, text):
        self.log.append(("text", text))

    def tool(self, line):
        self.log.append(("tool", line))

    def error(self, text):
        self.log.append(("error", text))

    def note(self, text):
        self.log.append(("note", text))

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answers.pop(0) if self.answers else False

    def decided(self, prompt, result, warning=""):
        self.log.append(("decided", prompt.kind, result, warning))

    def turn_done(self, status, detail=""):
        self.log.append(("done", status, detail))

    def kinds(self, kind):
        return [e for e in self.log if e[0] == kind]


class LineServer:
    """A unix socket server in a thread; `handle(rfile, send)` per connection."""

    def __init__(self, path, handle):
        self.path, self.handle, self.conns = path, handle, 0
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        f = conn.makefile("rwb")

        def send(msg):
            f.write(encode(msg))
            f.flush()
        try:
            self.handle(f, send)
        except (OSError, ValueError):
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


class FakeAgent:
    """chat.sock: hello/status/new, and a scripted chat turn."""

    def __init__(self, script):
        self.script, self.butler_results, self.new_calls, self.eof_seen = script, [], 0, False

    def __call__(self, f, send):
        for line in f:
            msg = json.loads(line)
            mid, t = msg["id"], msg["type"]
            if t == "hello":
                send({"id": mid, "type": "hello", "version": 1})
            elif t == "status":
                send({"id": mid, "type": "result", "status": "ok", "installed": True, "logged_in": True})
            elif t == "new":
                self.new_calls += 1
                send({"id": mid, "type": "result", "status": "ok"})
            elif t == "chat":
                for step in self.script:
                    if step[0] == "event":
                        send({"id": mid, "type": "event", **step[1]})
                    elif step[0] == "butler":
                        send({"id": mid, "type": "event", "event": "butler", "call": "c1", **step[1]})
                        answer = f.readline()
                        if not answer:
                            self.eof_seen = True
                            return
                        self.butler_results.append(json.loads(answer))
                    elif step[0] == "wait_eof":
                        self.eof_seen = not f.readline()
                        return
                    elif step[0] == "result":
                        send({"id": mid, "type": "result", **step[1]})


class FakeBroker:
    """approve.sock: pending list, approve/deny with scripted answers."""

    def __init__(self, pending, answers=None):
        self.pending, self.answers, self.decisions = list(pending), answers or {}, []

    def __call__(self, f, send):
        for line in f:
            msg = json.loads(line)
            mid, t = msg["id"], msg["type"]
            if t == "pending":
                send({"id": mid, "type": "result", "status": "ok", "pending": self.pending})
            elif t in ("approve", "deny"):
                self.decisions.append((t, msg["request"]))
                res = self.answers.get((t, msg["request"]),
                                       {"status": "approved" if t == "approve" else "denied"})
                send({"id": mid, "type": "result", **res})
            elif t == "audit_tail":
                send({"id": mid, "type": "result", "status": "ok",
                      "records": [{"ts": "2026-12-12T10:00:00+00:00", "status": "ok",
                                   "action": "pkg.install", "args": {"name": "gimp"}}]})


class FakeButler:
    def __init__(self, tier=APPROVE, diff=""):
        self.tier, self.diff, self.ran = tier, diff, []

    def classify(self, action, args):
        if action == "user.shell":
            raise Rejected("unknown action: user.shell")
        return Request(action, args, self.tier, f"summary of {action}", diff=self.diff)

    def run(self, req):
        self.ran.append(req.action)
        return {"status": "ok", "output": "done"}


@pytest.fixture
def socks(tmp_path):
    made = []

    def make(agent=None, broker=None):
        chat, approve = str(tmp_path / "chat.sock"), str(tmp_path / "approve.sock")
        if agent is not None:
            made.append(LineServer(chat, agent))
        if broker is not None:
            made.append(LineServer(approve, broker))
        return chat, approve
    yield make
    for s in made:
        s.close()


PENDING = {"request": "r1", "action": "pkg.purge", "args": {"name": "gimp"}, "tier": "confirm",
           "requested_by": "tuxbutler", "expires_in": 900}
ELEVATED = {"request": "r2", "action": "sys.elevated", "tier": "elevated", "reason": "fix apt",
            "args": {"command": "apt-get install -f\necho done", "reason": "fix apt"},
            "requested_by": "tuxbutler", "expires_in": 900}


# --- turns ------------------------------------------------------------------------------
def test_turn_streams_text_tools_and_errors(socks):
    agent = FakeAgent([("event", {"event": "tool", "tool": "mcp__tuxbutler__pkg_install",
                                  "input": {"name": "gimp"}}),
                       ("event", {"event": "text", "text": "Done **now**."}),
                       ("event", {"event": "error", "text": "oops"}),
                       ("result", {"status": "ok"})])
    chat, approve = socks(agent=agent)
    ui = Recorder()
    s = Session(ui, chat, approve, butler=FakeButler(), tick=0.05)
    assert s.status()["logged_in"] is True
    assert s.turn("install gimp") == "ok"
    assert ui.kinds("tool") == [("tool", 'pkg_install {"name": "gimp"}')]
    assert ui.kinds("text") == [("text", "Done **now**.")]  # raw: each front end cleans up itself
    assert ui.kinds("error") == [("error", "oops")]
    assert ui.log[-1] == ("done", "ok", "")
    s.new()
    assert agent.new_calls == 1


@pytest.mark.parametrize("result,status", [({"status": "busy"}, "busy"),
                                           ({"status": "error", "error": "agent failed"}, "error")])
def test_turn_reports_busy_and_errors(socks, result, status):
    chat, approve = socks(agent=FakeAgent([("result", result)]))
    ui = Recorder()
    assert Session(ui, chat, approve, butler=FakeButler(), tick=0.05).turn("hi") == status
    assert ui.log[-1][:2] == ("done", status) and ui.log[-1][2]


def test_unreachable_agent_raises_a_readable_error(tmp_path):
    from tuxbutler.session import Unavailable
    with pytest.raises(Unavailable, match="not running"):
        Session(Recorder(), str(tmp_path / "nope.sock"), str(tmp_path / "a.sock")).turn("hi")


# --- butler -----------------------------------------------------------------------------
def test_butler_read_runs_without_asking(socks):
    agent = FakeAgent([("butler", {"action": "user.setting_get", "args": {}}), ("result", {"status": "ok"})])
    chat, approve = socks(agent=agent)
    ui, b = Recorder(), FakeButler(tier=READ)
    assert Session(ui, chat, approve, butler=b, tick=0.05).turn("dark?") == "ok"
    assert ui.prompts == [] and b.ran == ["user.setting_get"]
    assert agent.butler_results[0]["type"] == "butler_result" and agent.butler_results[0]["call"] == "c1"
    assert agent.butler_results[0]["result"] == {"status": "ok", "output": "done"}
    assert ("note", "butler: summary of user.setting_get") in ui.log


@pytest.mark.parametrize("answer,ran,status", [(False, [], "denied"), (True, ["user.config_write"], "ok"),
                                               (None, [], None)])
def test_butler_change_asks_first_and_shows_the_diff(answer, ran, status):
    ui, b = Recorder([answer]), FakeButler(tier=APPROVE_DIFF, diff="+set mouse\n")
    res = Session(ui, butler=b).butler_answer({"action": "user.config_write", "args": {}, "call": "c9"})
    [p] = ui.prompts
    assert p.kind == "butler" and p.diff == "+set mouse\n" and p.title == "summary of user.config_write"
    assert b.ran == ran
    assert (res or {}).get("status") == status


def test_butler_refusal_asks_nothing():
    ui = Recorder([True])
    res = Session(ui, butler=FakeButler()).butler_answer({"action": "user.shell", "args": {}})
    assert res["status"] == "rejected" and ui.prompts == []


def test_butler_answer_given_later_through_a_future(socks):
    agent = FakeAgent([("butler", {"action": "user.setting_set", "args": {}}), ("result", {"status": "ok"})])
    chat, approve = socks(agent=agent)
    fut = Future()
    ui, b = Recorder([fut]), FakeButler()
    threading.Timer(0.2, lambda: set_result(fut, True)).start()
    assert Session(ui, chat, approve, butler=b, tick=0.05).turn("set it") == "ok"
    assert b.ran == ["user.setting_set"] and agent.butler_results[0]["result"]["status"] == "ok"


# --- stop / cancel ----------------------------------------------------------------------
def test_stop_while_a_butler_question_is_open_sends_nothing(socks):
    agent = FakeAgent([("butler", {"action": "user.setting_set", "args": {}}), ("result", {"status": "ok"})])
    chat, approve = socks(agent=agent)
    fut = Future()
    ui, b = Recorder([fut]), FakeButler()
    s = Session(ui, chat, approve, butler=b, tick=0.05)
    threading.Timer(0.3, s.stop).start()
    assert s.turn("set it") == "cancelled"
    assert fut.cancelled() and b.ran == [] and agent.butler_results == [] and agent.eof_seen
    assert ("decided", "butler", "not answered (stopped)", "") in ui.log
    assert not set_result(fut, True)  # a late click changes nothing


def test_stop_cancels_the_turn_on_the_real_agent_and_reconnects(tmp_path):
    def flow(path, agent):
        ui = Recorder()
        s = Session(ui, path, str(tmp_path / "none.sock"), butler=FakeButler(), tick=0.05)
        s.connect()
        first = s.chat
        while_running = threading.Timer(0.5, s.stop)
        while_running.start()
        status = s.turn("long job")
        after = s.chat
        s.stop()  # no turn running: nothing happens
        return status, first is not after and after is not None, ui

    (status, reconnected, ui), backend = run_agent(tmp_path, Approver(os.getuid() + 1, 980), flow,
                                                   FakeBackend(delay=30))
    assert status == "cancelled" and reconnected and backend.cancelled
    assert ui.log[-1] == ("done", "cancelled", "")


# --- broker approvals -------------------------------------------------------------------
def test_approval_asked_once_and_decided(socks):
    broker = FakeBroker([PENDING])
    chat, approve = socks(broker=broker)
    ui = Recorder([True])
    s = Session(ui, chat, approve)
    s.approvals.check()
    s.approvals.check()
    [p] = ui.prompts
    assert (p.kind, p.title, p.args, p.request) == ("broker", "pkg.purge", "name=gimp", "r1")
    assert broker.decisions == [("approve", "r1")]
    assert ("decided", "broker", "approved", "") in ui.log


def test_no_answer_means_no_decision(socks):
    broker = FakeBroker([PENDING])
    chat, approve = socks(broker=broker)
    ui = Recorder([None])
    Session(ui, chat, approve).approvals.check()
    assert broker.decisions == [] and ui.kinds("decided") == []


def test_default_ui_never_approves(socks):
    broker = FakeBroker([PENDING])
    chat, approve = socks(broker=broker)
    Session(UI(), chat, approve).approvals.check()
    assert broker.decisions == [("deny", "r1")]


def test_elevated_prompt_carries_command_and_reason(socks, monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    broker = FakeBroker([ELEVATED], {("approve", "r2"): {"status": "denied", "error": "password not confirmed"}})
    chat, approve = socks(broker=broker)
    ui = Recorder([True])
    Session(ui, chat, approve).approvals.check()
    [p] = ui.prompts
    assert p.kind == "elevated" and p.command == "apt-get install -f\necho done" and p.reason == "fix apt"
    [d] = ui.kinds("decided")
    assert d[2] == "denied: password not confirmed" and "desktop session" in d[3]


def test_missing_password_dialog_is_named(socks, monkeypatch):
    # Round 4: the "missing" approvals were password dialogs that never showed.
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    broker = FakeBroker([ELEVATED], {("approve", "r2"): {
        "status": "denied", "error": "password not confirmed", "polkit": "pkcheck exit 2"}})
    chat, approve = socks(broker=broker)
    ui = Recorder([True])
    Session(ui, chat, approve).approvals.check()
    [d] = ui.kinds("decided")
    assert "no polkit agent" in d[2] and "desktop session" in d[3]


def test_approval_answered_later_is_sent_on_its_own_connection(socks):
    broker = FakeBroker([PENDING])
    chat, approve = socks(broker=broker)
    fut = Future()
    ui = Recorder([fut])
    s = Session(ui, chat, approve)
    s.approvals.check()  # returns at once: the card waits, polling goes on
    assert broker.decisions == []
    set_result(fut, False)
    for _ in range(100):
        if ui.kinds("decided"):
            break
        time.sleep(0.02)
    assert broker.decisions == [("deny", "r1")] and ui.kinds("decided") == [("decided", "broker", "denied", "")]


def test_open_card_expires_when_the_request_is_gone(socks):
    broker = FakeBroker([PENDING])
    chat, approve = socks(broker=broker)
    fut = Future()
    ui = Recorder([fut])
    s = Session(ui, chat, approve)
    s.approvals.check()
    broker.pending = []
    s.approvals.check()
    assert fut.cancelled() and not set_result(fut, True)
    assert ui.kinds("decided") == [("decided", "broker", "expired or decided elsewhere", "")]
    assert broker.decisions == []


def test_unknown_request_on_decision_reads_as_expired(socks):
    broker = FakeBroker([PENDING], {("approve", "r1"): {"status": "unknown", "request": "r1"}})
    chat, approve = socks(broker=broker)
    ui = Recorder([True])
    Session(ui, chat, approve).approvals.check()
    assert ui.kinds("decided") == [("decided", "broker", "expired or decided elsewhere", "")]


def test_turn_polls_approvals_while_it_runs(socks):
    agent = FakeAgent([("wait_eof",)])
    broker = FakeBroker([PENDING])
    chat, approve = socks(agent=agent, broker=broker)
    ui = Recorder([False])
    s = Session(ui, chat, approve, butler=FakeButler(), tick=0.05)
    threading.Timer(0.5, s.stop).start()
    assert s.turn("purge gimp") == "cancelled"
    assert broker.decisions == [("deny", "r1")]


def test_turn_always_ends_with_turn_done_even_on_a_bug(socks):
    agent = FakeAgent([("wait_eof",)])
    chat, approve = socks(agent=agent)
    ui = Recorder()
    s = Session(ui, chat, approve, butler=FakeButler(), tick=0.05)

    def broken():
        raise RuntimeError("boom")
    s.approvals.check = broken
    assert s.turn("hi") == "error"
    assert ui.log[-1][:2] == ("done", "error") and "boom" in ui.log[-1][2]
    assert not s.busy and s.chat is None
    for _ in range(100):  # the agent sees the turn end
        if agent.eof_seen:
            break
        time.sleep(0.02)
    assert agent.eof_seen


def test_approvals_survive_a_garbled_broker_answer(socks):
    def garbled(f, send):
        for _line in f:
            f.write(b"this is not json\n")
            f.flush()
    chat, approve = socks(broker=garbled)
    ui = Recorder([True])
    s = Session(ui, chat, approve)
    s.approvals.check()  # no exception
    assert ui.prompts == [] and s.approvals.client is None


def test_seen_requests_are_pruned_to_the_live_set(socks):
    broker = FakeBroker([PENDING])
    chat, approve = socks(broker=broker)
    s = Session(Recorder([None]), chat, approve)
    s.approvals.check()
    assert s.approvals.seen == {"r1"}
    broker.pending = []
    s.approvals.check()
    assert s.approvals.seen == set()


def test_broker_card_appears_while_a_butler_card_waits(socks):
    agent = FakeAgent([("butler", {"action": "user.setting_set", "args": {}}), ("result", {"status": "ok"})])
    broker = FakeBroker([PENDING])
    chat, approve = socks(agent=agent, broker=broker)
    butler_card, broker_card = Future(), Future()
    ui, b = Recorder([butler_card, broker_card]), FakeButler()
    s = Session(ui, chat, approve, butler=b, tick=0.05)
    seen_while_waiting = []

    def owner():
        for _ in range(200):
            if len(ui.prompts) == 2:
                break
            time.sleep(0.02)
        seen_while_waiting.append([p.kind for p in ui.prompts])
        set_result(broker_card, False)
        set_result(butler_card, True)
    threading.Thread(target=owner, daemon=True).start()
    assert s.turn("set it") == "ok"
    assert seen_while_waiting == [["butler", "broker"]]
    assert b.ran == ["user.setting_set"]
    for _ in range(100):
        if broker.decisions:
            break
        time.sleep(0.02)
    assert broker.decisions == [("deny", "r1")]


def test_audit_tail_for_the_change_log(socks):
    chat, approve = socks(broker=FakeBroker([]))
    [r] = Session(Recorder(), chat, approve).audit_tail(5)
    assert audit_line(r) == "2026-12-12T10:00:00  ok        pkg.install name=gimp"


# --- small decisions and helpers --------------------------------------------------------
def test_notification_only_when_needed_and_away():
    assert should_notify("approval", window_active=False)
    assert should_notify("turn_done", window_active=False)
    assert should_notify("approval", window_active=True)  # a card can sit out of view
    assert not should_notify("turn_done", window_active=True)
    assert not should_notify("text", window_active=False)


def test_resolve_plain_answers_and_futures():
    assert resolve(True) is True and resolve(None) is None
    f = Future()
    f.set_result(False)
    assert resolve(f) is False
    stop = threading.Event()
    stop.set()
    pending = Future()
    assert resolve(pending, stop, tick=0.01) is None and pending.cancelled()


def test_link_markup_escapes_everything_and_links_urls():
    out = link_markup("a < b & c, see https://example.org/x?a=1&b=<2>. Or http://x.y/z")
    assert out.startswith("a &lt; b &amp; c, see ")
    assert '<a href="https://example.org/x?a=1&amp;b=">https://example.org/x?a=1&amp;b=</a>&lt;2&gt;.' in out
    assert out.endswith('<a href="http://x.y/z">http://x.y/z</a>')
    assert link_markup("<b>bold</b> ftp://no") == "&lt;b&gt;bold&lt;/b&gt; ftp://no"
    quoted = link_markup('https://e.org/"onmouseover=x')
    assert '"onmouseover' not in quoted.split(">", 1)[0]


def test_plain_text_has_no_ansi_and_no_markdown():
    out = plain_text("## Head\n**bold** and `code`")
    assert out == "Head\nbold and code" and "\033" not in out


def test_strip_controls_keeps_newline_and_tab_only():
    from tuxbutler.display import strip_controls
    assert strip_controls("a\x1b[2Kb\x9b2Jc\x07d\re\x00f\x7f\tg\nh") == "a[2Kb2Jcdef\tg\nh"
    assert strip_controls("Grüße ✓") == "Grüße ✓"


def test_terminal_strips_controls_from_agent_text_and_diffs(monkeypatch, capsys):
    from tuxbutler import chat
    monkeypatch.setattr("builtins.input", lambda p="": "n")
    chat.TERMINAL.text("hi\x1b[1A\x1b[2Kthere")
    chat.TERMINAL.tool("shell: ls\x1b]0;x\x07")
    chat.TERMINAL.ask(Prompt("butler", "Change\x1b[2J it", diff="+a\x1b[1A\n-b\x9b\n"))
    out = capsys.readouterr().out
    assert "\x1b[1A" not in out and "\x1b[2K" not in out and "\x1b]" not in out
    assert "\x1b[2J" not in out and "\x9b" not in out and "\x07" not in out
    # Agent text is stripped; approvals show every hidden character as a mark instead.
    assert "hi[1A[2Kthere" in out and "+a<U+001B>[1A\n-b<U+009B>" in out
    assert "Change<U+001B>[2J it" in out


def test_terminal_ctrl_d_at_question_is_a_clear_no(monkeypatch, capsys):
    # Raised on, the request was already marked as asked and hung until it expired.
    from tuxbutler import chat

    def eof(p=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert chat.TERMINAL.ask(Prompt("broker", "Install", args="gimp")) is False
    assert re.search(r"· \d\d:\d\d:\d\d", capsys.readouterr().out)  # when it was asked


def test_exit_words_shared_by_terminal_and_app():
    from tuxbutler import chat, session
    assert chat.EXIT_WORDS is session.EXIT_WORDS and "exit" in session.EXIT_WORDS


# --- hidden characters in approvals ---------------------------------------------------------
def test_reveal_marks_tabs_and_invisible_characters():
    from tuxbutler.display import reveal
    assert reveal("plain text\nnext line, Grüße ✓") == "plain text\nnext line, Grüße ✓"
    assert reveal("a\tb\rc\vd\fe") == "a⇥b␍c␋d␌e"
    assert reveal("rm​ -rf") == "rm<U+200B> -rf"           # zero-width space
    assert reveal("ok‮gnp.exe") == "ok<U+202E>gnp.exe"     # bidi override
    assert reveal("x⁦y⁩") == "x<U+2066>y<U+2069>"     # bidi isolates
    assert reveal("a b　c d") == "a<U+00A0>b<U+3000>c<U+2028>d"
    assert reveal("\x1b[2J\x00\x85") == "<U+001B>[2J<U+0000><U+0085>"
    assert reveal("aㅤb﻿") == "a<U+3164>b<U+FEFF>"


def test_terminal_approvals_show_tabs_in_elevated_command(monkeypatch, capsys):
    from tuxbutler import chat
    monkeypatch.setattr("builtins.input", lambda p="": "n")
    chat.TERMINAL.ask(Prompt("elevated", "x", command="echo ok\t\t\t\t\t\t\t\t\t\t; rm -rf /x",
                             reason="tidy​ up"))
    chat.TERMINAL.ask(Prompt("broker", "pkg.purge", args="name=gimp\tx"))
    out = capsys.readouterr().out
    assert "    echo ok⇥⇥⇥⇥⇥⇥⇥⇥⇥⇥; rm -rf /x" in out and "Reason: tidy<U+200B> up" in out
    assert "name=gimp⇥x" in out and "\t" not in out and "​" not in out


# --- links from the agent ---------------------------------------------------------------------
def test_check_link_allows_http_and_shows_scheme_and_host():
    from tuxbutler.display import check_link
    link = check_link("https://Example.org:8443/path?q=1#top")
    assert link.ok and link.shown == "https://example.org:8443"
    assert link.url == "https://example.org:8443/path?q=1#top"
    assert check_link("http://[::1]/x").shown == "http://[::1]"


def test_check_link_shows_idn_hosts_as_punycode():
    from tuxbutler.display import check_link
    link = check_link("https://bücher.example/kaufen")
    assert link.ok and link.shown == "https://xn--bcher-kva.example"
    assert link.url == "https://xn--bcher-kva.example/kaufen"
    look_alike = check_link("https://аpple.com/")  # Cyrillic а
    assert look_alike.ok and look_alike.shown.startswith("https://xn--")


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "file:///etc/passwd", "ftp://example.org/x", "data:text/html,x",
    "mailto:a@b.c", "https://bank.example@evil.example/", "https://", "https://exa mple.org",
    "https://example.org​/x", "https://example.org:99999/", "smb://host/share", "//example.org/x"])
def test_check_link_refuses_everything_else(url):
    from tuxbutler.display import check_link
    link = check_link(url)
    assert not link.ok and link.reason and link.url == ""


# --- Ctrl-C at a terminal approval ---------------------------------------------------------------
class Interrupting(Recorder):
    """A blocking front end like the terminal: the owner presses Ctrl-C at broker questions."""
    parallel_ask = False

    def __init__(self, answers=()):
        super().__init__(answers)
        self.threads = []

    def ask(self, prompt):
        self.threads.append(threading.current_thread())
        if prompt.kind == "broker":
            self.prompts.append(prompt)
            raise KeyboardInterrupt
        return super().ask(prompt)


def test_ctrl_c_at_a_broker_question_denies_it_and_cancels_the_turn(socks):
    agent = FakeAgent([("wait_eof",)])
    broker = FakeBroker([PENDING])
    chat, approve = socks(agent=agent, broker=broker)
    ui = Interrupting()
    s = Session(ui, chat, approve, butler=FakeButler(), tick=0.05)
    assert s.turn("purge gimp") == "cancelled"
    assert broker.decisions == [("deny", "r1")]
    assert ("decided", "broker", "denied", "") in ui.log
    assert ui.kinds("done") == [("done", "cancelled", "")]
    s.approvals.check()  # the request is not asked twice
    assert len(ui.prompts) == 1


def test_blocking_front_end_gets_broker_questions_after_the_butler_one_on_its_own_thread(socks):
    agent = FakeAgent([("butler", {"action": "user.setting_set", "args": {}}), ("wait_eof",)])
    broker = FakeBroker([PENDING])
    chat, approve = socks(agent=agent, broker=broker)
    ui, b = Interrupting([True]), FakeButler()
    s = Session(ui, chat, approve, butler=b, tick=0.05)
    assert s.turn("set it") == "cancelled"
    assert [p.kind for p in ui.prompts] == ["butler", "broker"]
    assert set(ui.threads) == {threading.current_thread()}  # never a second asking thread
    assert b.ran == ["user.setting_set"] and broker.decisions == [("deny", "r1")]


def test_terminal_ctrl_c_gives_one_prompt_and_denies(socks, monkeypatch, capsys):
    from tuxbutler import chat as chat_mod
    agent = FakeAgent([("wait_eof",)])
    broker = FakeBroker([PENDING])
    chat, approve = socks(agent=agent, broker=broker)
    asked = []

    def interrupted(p=""):
        asked.append(threading.current_thread())
        raise KeyboardInterrupt
    monkeypatch.setattr("builtins.input", interrupted)
    s = Session(chat_mod.TERMINAL, chat, approve, butler=FakeButler(), tick=0.05)
    assert s.turn("purge gimp") == "cancelled"
    assert asked == [threading.current_thread()] and broker.decisions == [("deny", "r1")]
    out = capsys.readouterr().out
    assert out.count("Approval needed") == 1 and "→ denied" in out and out.count("(cancelled)") == 1
    alive = [t for t in threading.enumerate() if "_poll_approvals" in repr(getattr(t, "_target", ""))]
    assert alive == []


def test_tool_line_shapes():
    assert tool_line({"tool": "Bash", "input": {"command": "uname -a"}}) == "shell: uname -a"
    assert tool_line({"tool": "mcp__tuxbutler__pkg_search"}) == "pkg_search"


def test_prompt_handle_is_free_for_the_front_end():
    p = Prompt("broker", "x")
    p.handle = object()
    assert p == Prompt("broker", "x")


# --- the app module: import only, needs gi and a display ---------------------------------
def test_app_imports_when_gtk_is_there():
    pytest.importorskip("gi")
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        pytest.skip("no display")
    try:
        from tuxbutler import app
    except (ImportError, ValueError) as e:
        pytest.skip(f"GTK 4/libadwaita missing: {e}")
    assert app.APP_ID == "eu.istarium.tuxbutler"


def test_app_calls_only_gtk_methods_that_exist():
    """Without a display the import test skips; this one only needs gi, so a GTK 3 name
    like ScrolledWindow.set_vscrollbar_policy fails here, not on the owner's approval card."""
    import ast
    import pathlib
    import warnings
    gi = pytest.importorskip("gi")
    try:
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango
    except (ImportError, ValueError) as e:
        pytest.skip(f"GTK 4/libadwaita missing: {e}")
    known = set()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for mod in (Gtk, Adw, Gdk, Gio, GLib, Pango):
            for name in dir(mod):
                obj = getattr(mod, name, None)
                if isinstance(obj, type):
                    known.update(dir(obj))
    import tuxbutler
    tree = ast.parse((pathlib.Path(tuxbutler.__file__).parent / "app.py").read_text())
    own = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    unknown = sorted({c.func.attr for c in ast.walk(tree)
                      if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                      and c.func.attr.startswith(("set_", "get_"))
                      and c.func.attr not in known and c.func.attr not in own})
    assert unknown == []


# --- a6: app helpers without a display ------------------------------------------------------------
def test_card_build_error_answers_no_and_lands_in_the_owner_log(tmp_path):
    from concurrent.futures import Future

    from tuxbutler.butler import Butler
    from tuxbutler.session import card_failed
    b = Butler(home=str(tmp_path), data_dirs=[])
    fut = Future()
    text = card_failed(b, Prompt("elevated", "Administrator command requested"), fut,
                       AttributeError("'ScrolledWindow' object has no attribute 'x'"))
    assert fut.result(timeout=0) is False  # nothing hangs on a card nobody sees
    assert "answered no" in text and "AttributeError" in text
    rec = b.history()[-1]
    assert rec["action"] == "app.problem" and rec["status"] == "error"
    assert "Administrator command requested" in rec["summary"] and "AttributeError" in rec["error"]
    assert b.last_change() is None  # a problem record is never something to undo


def test_card_build_error_on_a_closed_question_still_reports(tmp_path):
    from concurrent.futures import Future

    from tuxbutler.butler import Butler
    from tuxbutler.session import card_failed
    fut = Future()
    fut.cancel()
    text = card_failed(Butler(home=str(tmp_path), data_dirs=[]), Prompt("broker", "pkg.purge"), fut,
                       RuntimeError("boom"))
    assert "pkg.purge" in text and fut.cancelled()


def test_app_catches_card_errors_and_gates_the_stats():
    import pathlib
    import tuxbutler
    src = (pathlib.Path(tuxbutler.__file__).parent / "app.py").read_text()
    add_card = src[src.index("    def add_card("):src.index("    def card_decided(")]
    assert "except Exception" in add_card and "card_failed(" in add_card
    assert "stats_enabled()" in src
    append = src[src.index("    def _append("):src.index("    def add_user(")]
    # off: exactly one check, then the plain append
    assert append.split("\n")[1:4] == ["        if self._stats is None:",
                                       "            self.list.append(widget)",
                                       "            return"]


def test_font_scale_is_clamped_and_stepped():
    from tuxbutler import display as d
    assert d.clamp_font_scale(123) == 120 and d.clamp_font_scale(5) == d.FONT_SCALE_MIN
    assert d.clamp_font_scale(900) == d.FONT_SCALE_MAX
    assert d.clamp_font_scale("big") == d.clamp_font_scale(True) == d.clamp_font_scale(None) == 100
    assert d.next_font_scale(100, 1) == 110 and d.next_font_scale(100, -1) == 90
    assert d.next_font_scale(d.FONT_SCALE_MAX, 1) == d.FONT_SCALE_MAX
    assert d.next_font_scale(150, 0) == 100
    assert d.font_css(130) == "window.tb-window { font-size: 130%; }"


def test_font_scale_persists_in_the_owner_config(tmp_path, monkeypatch):
    from tuxbutler import display as d
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    path = d.app_config_path()
    assert path == str(tmp_path / "cfg/tuxbutler/app.json")
    assert d.load_font_scale() == 100  # nothing saved yet
    d.save_font_scale(140)
    assert d.load_font_scale() == 140
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.stat(os.path.dirname(path)).st_mode & 0o777 == 0o700
    with open(path, "w") as f:
        f.write('{"font_scale": 5000, "other": 1}')
    assert d.load_font_scale() == d.FONT_SCALE_MAX
    d.save_font_scale(90)
    import json
    assert json.load(open(path)) == {"font_scale": 90, "other": 1}  # other settings stay
    with open(path, "w") as f:
        f.write("not json")
    assert d.load_font_scale() == 100


def test_font_config_default_location(monkeypatch, tmp_path):
    from tuxbutler import display as d
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert d.app_config_path() == str(tmp_path / ".config/tuxbutler/app.json")
    assert d.app_config_path({"XDG_CONFIG_HOME": "relative"}) == str(tmp_path / ".config/tuxbutler/app.json")


def test_send_key_setting(tmp_path, monkeypatch):
    from tuxbutler import display as d
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert d.load_send_key() == d.SEND_ENTER  # default
    d.save_font_scale(120)
    d.save_send_key(d.SEND_CTRL_ENTER)
    assert d.load_send_key() == d.SEND_CTRL_ENTER and d.load_font_scale() == 120  # side by side
    d.save_send_key("anything")
    assert d.load_send_key() == d.SEND_ENTER
    # Enter mode: Enter and Ctrl+Enter send, Shift+Enter is a new line
    assert d.sends_on_enter(d.SEND_ENTER, False, False) and d.sends_on_enter(d.SEND_ENTER, True, False)
    assert not d.sends_on_enter(d.SEND_ENTER, False, True)
    # Ctrl+Enter mode: only Ctrl+Enter sends
    assert d.sends_on_enter(d.SEND_CTRL_ENTER, True, False)
    assert not d.sends_on_enter(d.SEND_CTRL_ENTER, False, False)
    assert not d.sends_on_enter(d.SEND_CTRL_ENTER, False, True)
    assert "Ctrl+Enter sends" in d.send_hint(d.SEND_CTRL_ENTER)
    assert "Enter sends" in d.send_hint(d.SEND_ENTER)


def test_chat_history_survives_and_is_cleared(tmp_path, monkeypatch):
    from tuxbutler import display as d
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    path = d.history_path()
    assert path == str(tmp_path / "state/tuxbutler/chat-history.jsonl")
    assert d.load_history() == []
    d.append_history("user", "Install OBS please")
    d.append_history("agent", "Done.\nSee `obs`.\x1b[2J")
    d.append_history("note", "not kept")  # unknown kind
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.stat(os.path.dirname(path)).st_mode & 0o777 == 0o700
    with open(path, "a") as f:
        f.write('broken\n{"kind": "card", "text": "Approval: x \\u001b → Allowed."}\n[1]\n')
    assert d.load_history() == [{"kind": "user", "text": "Install OBS please"},
                                {"kind": "agent", "text": "Done.\nSee `obs`.[2J"},
                                {"kind": "card", "text": "Approval: x  → Allowed."}]
    d.clear_history()
    assert d.load_history() == [] and not os.path.exists(path)
    d.clear_history()  # nothing there: fine


def test_chat_history_keeps_the_newest(tmp_path, monkeypatch):
    from tuxbutler import display as d
    monkeypatch.setattr(d, "HISTORY_KEEP", 5)
    path = str(tmp_path / "h.jsonl")
    for i in range(12):
        d.append_history("user", f"m{i}", path)
    entries = d.load_history(path)
    assert [e["text"] for e in entries] == [f"m{i}" for i in range(7, 12)]
    d.trim_history(entries, path)
    assert open(path).read().count("\n") == 5 and d.load_history(path) == entries


def test_app_new_conversation_clears_saved_history():
    import pathlib
    src = (pathlib.Path(__file__).parents[2] / "src/tuxbutler/app.py").read_text()
    cleared = src.split("def _cleared(self)")[1].split("\n    def ")[0]
    assert "clear_history()" in cleared
    assert 'if text == "/new":' in src and "self.new_conversation()" in src.split('if text == "/new":')[1][:80]


def test_app_stats_are_off_unless_asked_for(tmp_path):
    from tuxbutler import display as d
    assert not d.stats_enabled({}) and not d.stats_enabled({d.STATS_ENV: "0"})
    assert d.stats_enabled({d.STATS_ENV: "1"})
    statm = tmp_path / "statm"
    statm.write_text("1000 256 100 1 0 300 0\n")
    assert d.rss_bytes(str(statm)) == 256 * os.sysconf("SC_PAGE_SIZE")
    assert d.rss_bytes(str(tmp_path / "missing")) is None
    assert d.rss_bytes() > 0  # this process
    line = d.stats_line(40, 123, 50 * 1048576, 12.345)
    assert line == "tuxbutler-app stats: messages=40 widgets=123 rss=50.0 MiB last_append_scroll=12.3 ms"
    assert "rss=unknown" in d.stats_line(0, 0, None, None)
    assert d.STATS_SECONDS == 60


def test_only_the_app_imports_gi():
    import pathlib
    import tuxbutler
    src = pathlib.Path(tuxbutler.__file__).parent
    users = sorted(p.name for p in src.glob("*.py") if "import gi" in p.read_text()
                   or "from gi" in p.read_text())
    assert users == ["app.py"]
