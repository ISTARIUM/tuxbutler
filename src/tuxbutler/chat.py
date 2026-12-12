"""`tuxbutler chat`: terminal chat with the agent over chat.sock (spec §4.3).

While the agent works, this program watches approve.sock itself and asks the owner
directly. The agent never sees or answers that question.

It is also the butler front end: owner-account actions arrive as `butler` events, are
checked and run here as the owner (after asking, except reads), and answered on chat.sock.
"""

from __future__ import annotations

import json
import os
import queue
import re
import socket
import sys
import threading

from .butler import READ, Butler, Rejected
from .client import Client, access_hint
from .protocol import BUTLER_MAX_LINE

CHAT_SOCK = "/run/tuxbutler/chat.sock"
APPROVE_SOCK = "/run/tuxbutler/approve.sock"
DIM, BOLD, RESET = ("\033[2m", "\033[1m", "\033[0m") if sys.stdout.isatty() else ("", "", "")
_ANSI = re.compile(r"\033\[[0-9;]*m")


def rl_prompt(text: str) -> str:
    """Prompt for input(): readline must not count ANSI codes as width, or long
    input wraps onto itself instead of the next line. \\001/\\002 mark them."""
    return _ANSI.sub(lambda m: f"\001{m.group(0)}\002", text)
HELP = "Type your message. /new starts a new conversation, /exit or Ctrl-D quits."
# Bare words too: people type "exit" and the agent cannot close the chat for them.
EXIT_WORDS = {"/exit", "/quit", "exit", "quit"}
YES = ("y", "yes", "j", "ja")
# One question on the terminal at a time: broker approvals and butler approvals.
ASK = threading.Lock()
# Elevated approval: the broker's polkit check may take 120 s (the owner types a password).
PASSWORD_WAIT = 150


def _connect(path: str) -> Client:
    try:
        return Client(path, max_line=BUTLER_MAX_LINE)
    except PermissionError:
        sys.exit("No access: " + access_hint())
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit("The tuxbutler agent is not running.")


def _short(value, n=80) -> str:
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return s if len(s) <= n else s[:n - 1] + "…"


_FENCE = re.compile(r"^\s*```.*$\n?", re.M)
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+", re.M)
_STRONG = re.compile(r"(\*\*|__)(?=\S)(.+?)(?<=\S)\1")
_EM = re.compile(r"(?<![\w*])\*(?=\S)([^*\n]+?)(?<=\S)\*(?![\w*])")
_CODE = re.compile(r"`([^`\n]+)`")


def plain(text: str) -> str:
    """Markdown the model writes anyway, made readable for a raw terminal.

    The prompt forbids Markdown, but the model slips (laptop round 2), so the
    chat cleans up what it prints instead of trusting the prompt."""
    text = _FENCE.sub("", text)
    text = _HEADING.sub("", text)
    text = _STRONG.sub(lambda m: f"{BOLD}{m.group(2)}{RESET}", text)
    text = _EM.sub(r"\1", text)
    return _CODE.sub(r"\1", text)


def show(ev: dict) -> None:
    kind = ev.get("event")
    if kind == "text":
        print(f"\n{plain(ev['text'])}", flush=True)
    elif kind == "tool":
        name, inp = str(ev.get("tool")), ev.get("input") or {}
        if name.startswith("mcp__tuxbutler__"):
            line = f"{name[16:]} {_short(inp)}" if inp else name[16:]
        elif name == "Bash":
            line = f"shell: {_short(inp.get('command', ''))}"
        else:
            line = f"{name} {_short(inp)}"
        print(f"{DIM}  · {line}{RESET}", flush=True)
    elif kind == "error":
        print(f"  ! {ev.get('text')}", flush=True)


def _args(args: dict) -> str:
    return " ".join(f"{k}={v}" for k, v in (args or {}).items() if v is not None)


class Approvals:
    """Asks the owner about new pending broker requests, on this terminal."""

    def __init__(self, path: str = APPROVE_SOCK):
        self.path, self.seen, self.client = path, set(), None

    def check(self) -> None:
        try:
            if self.client is None:
                self.client = Client(self.path, timeout=5)
            items = self.client.request("pending").get("pending", [])
        except OSError:
            self.client = None
            return
        for p in items:
            if p["request"] in self.seen:
                continue
            self.seen.add(p["request"])
            elevated = p.get("tier") == "elevated"
            with ASK:
                if elevated:
                    print(elevated_block(p))
                else:
                    print(f"\n{BOLD}Approval needed:{RESET} {p['action']} {_args(p['args'])}")
                answer = input(rl_prompt(f"{BOLD}Allow this? [y/N] {RESET}")).strip().lower()
            ok = answer in YES
            if ok and elevated:
                # The broker waits for the password dialog before it answers.
                self.client.sock.settimeout(PASSWORD_WAIT)
            try:
                res = self.client.request("approve" if ok else "deny", request=p["request"])
                self.client.sock.settimeout(5)
            except OSError as e:
                self.client = None
                print(f"  ! approval not delivered: {e}", flush=True)
                return
            if elevated and res.get("error") == "password not confirmed":
                print(f"{DIM}  → denied: password not confirmed{RESET}", flush=True)
                if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                    print("  ! no password prompt available: run this from the desktop session",
                          flush=True)
                continue
            print(f"{DIM}  → {res.get('status', res.get('error'))}{RESET}", flush=True)


def elevated_block(p: dict) -> str:
    """The owner sees the command exactly as it will run, and the agent's reason."""
    command = "\n".join("    " + line for line in str(p["args"].get("command", "")).split("\n"))
    return (f"\n{BOLD}Administrator command requested{RESET} (runs as root, in a cage without "
            f"access to homes, disks, firmware):\n{command}\n"
            f"Reason: {p.get('reason') or p['args'].get('reason')}\n"
            f"Your password will be asked next.")


def butler_answer(butler: Butler, ev: dict) -> dict:
    """Check, ask (unless read-only) and run one owner-account action; the result for agentd."""
    try:
        req = butler.classify(ev.get("action"), ev.get("args"))
    except Rejected as e:
        print(f"{DIM}  · butler refused: {e}{RESET}", flush=True)
        return {"status": "rejected", "error": str(e)}
    if req.tier == READ:
        print(f"{DIM}  · butler: {req.summary}{RESET}", flush=True)
        return butler.run(req)
    with ASK:
        print(f"\n{BOLD}Approval needed (your account):{RESET} {req.summary}")
        if req.diff:
            print(req.diff.rstrip("\n"))
        answer = input(rl_prompt(f"{BOLD}Allow this? [y/N] {RESET}")).strip().lower()
    if answer not in YES:
        print(f"{DIM}  → denied{RESET}", flush=True)
        return {"status": "denied"}
    try:
        res = butler.run(req)
    except OSError as e:  # e.g. the owner log is not writable
        res = {"status": "failed", "error": str(e)}
    print(f"{DIM}  → {res.get('status')}{': ' + res['error'] if res.get('error') else ''}{RESET}",
          flush=True)
    return res


def turn(c: Client, text: str, approvals: Approvals, path: str = CHAT_SOCK,
         butler: Butler | None = None) -> Client:
    """Send one message and wait for the answer, asking approvals meanwhile."""
    box: dict = {}
    calls: queue.Queue = queue.Queue()

    def on_event(ev):
        # Butler questions are answered on the main thread, so Ctrl-C reaches them.
        if ev.get("event") == "butler":
            calls.put(ev)
        else:
            show(ev)

    def run():
        try:
            box["res"] = c.request("chat", on_event=on_event, text=text)
        except (OSError, ValueError) as e:
            box["err"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        while t.is_alive():
            try:
                ev = calls.get(timeout=1.0)
            except queue.Empty:
                if t.is_alive():
                    approvals.check()
                continue
            result = butler_answer(butler or Butler(), ev)
            try:
                c.send("butler_result", call=ev.get("call"), result=result)
            except (OSError, ValueError):
                pass  # connection gone; the chat thread reports it
    except KeyboardInterrupt:
        # Closing our side ends the turn on the agent; start a fresh connection.
        try:
            c.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        t.join(10)
        c.close()
        print("\n(cancelled)")
        return _ready(_connect(path))
    res = box.get("res") or {}
    status = res.get("status")
    if "err" in box:
        print(f"  ! connection lost: {box['err']}")
        return _ready(_connect(path))
    if status == "busy":
        print("  ! The agent is busy with another chat. Try again in a moment.")
    elif res.get("type") == "error" or status not in ("ok", None):
        print(f"  ! {res.get('error') or status}")
    return c


def _ready(c: Client) -> Client:
    hello = c.hello()
    if hello.get("type") != "hello":
        sys.exit(f"Agent refused the connection: {hello.get('error')}")
    return c


def run(new: bool = False, path: str = CHAT_SOCK, approve_path: str = APPROVE_SOCK) -> int:
    c = _ready(_connect(path))
    st = c.request("status")
    if not st.get("installed"):
        print("Claude Code is not installed for the agent. Run the setup again.")
        return 1
    if not st.get("logged_in"):
        print("The agent is not signed in to Claude yet. Run once:  sudo tuxbutler-login")
        return 1
    if new:
        c.request("new")
    try:
        import readline  # noqa: F401  line editing for input()
    except ImportError:
        pass
    approvals = Approvals(approve_path)
    butler = Butler()
    print(f"{BOLD}tuxbutler{RESET} chat. {HELP}")
    while True:
        try:
            print()
            text = input(rl_prompt(f"{BOLD}you>{RESET} ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not text:
            continue
        if text.lower() in EXIT_WORDS:
            return 0
        if text == "/new":
            c.request("new")
            print("New conversation.")
            continue
        if text == "/help":
            print(HELP)
            continue
        c = turn(c, text, approvals, path, butler)
