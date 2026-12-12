"""`tuxbutler chat`: terminal chat with the agent over chat.sock (spec §4.3).

The fallback front end next to the desktop app; both run on `session.Session`. While the
agent works, the session watches approve.sock itself and this program asks the owner
directly. The agent never sees or answers that question.

It is also a butler front end: owner-account actions arrive as `butler` events, are
checked and run here as the owner (after asking, except reads), and answered on chat.sock.
"""

from __future__ import annotations

import re
import sys
import threading

from . import session
from .butler import Butler
from .display import plain_text, strip_controls, tool_line
from .session import APPROVE_SOCK, CHAT_SOCK, PASSWORD_WAIT, Prompt, Session, Unavailable  # noqa: F401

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


def plain(text: str) -> str:
    """Markdown the model slips in, readable on a raw terminal (bold kept as ANSI bold)."""
    return plain_text(text, (BOLD, RESET))


def show(ev: dict) -> None:
    kind = ev.get("event")
    if kind == "text":
        TERMINAL.text(ev["text"])
    elif kind == "tool":
        TERMINAL.tool(tool_line(ev))
    elif kind == "error":
        TERMINAL.error(str(ev.get("text")))


def elevated_block(p: dict) -> str:
    """The owner sees the command exactly as it will run, and the agent's reason."""
    command = "\n".join("    " + line for line in str(p["args"].get("command", "")).split("\n"))
    return (f"\n{BOLD}Administrator command requested{RESET} (runs as root, in a cage without "
            f"access to homes, disks, firmware):\n{command}\n"
            f"Reason: {p.get('reason') or p['args'].get('reason')}\n"
            f"Your password will be asked next.")


class Terminal(session.UI):
    """The session's callbacks as terminal output; questions block on input()."""

    # Everything the agent could have written goes through strip_controls before the
    # terminal sees it: no escape sequence may redraw a question.
    def text(self, text):
        print(f"\n{plain(strip_controls(text))}", flush=True)

    def tool(self, line):
        print(f"{DIM}  · {strip_controls(line)}{RESET}", flush=True)

    def error(self, text):
        print(f"  ! {strip_controls(text)}", flush=True)

    def note(self, text):
        print(f"{DIM}  · {strip_controls(text)}{RESET}", flush=True)

    def ask(self, prompt: Prompt) -> bool:
        with ASK:
            if prompt.kind == "elevated":
                # Verbatim: the broker only accepts printable text for command and reason.
                print(elevated_block({"args": {"command": prompt.command}, "reason": prompt.reason}))
            elif prompt.kind == "butler":
                print(f"\n{BOLD}Approval needed (your account):{RESET} {strip_controls(prompt.title)}")
                if prompt.diff:
                    print(strip_controls(prompt.diff).rstrip("\n"))
            else:
                print(f"\n{BOLD}Approval needed:{RESET} {strip_controls(prompt.title)} "
                      f"{strip_controls(prompt.args)}")
            answer = input(rl_prompt(f"{BOLD}Allow this? [y/N] {RESET}")).strip().lower()
        return answer in YES

    def decided(self, prompt, result, warning=""):
        if result:
            print(f"{DIM}  → {strip_controls(result)}{RESET}", flush=True)
        if warning:
            print(f"  ! {strip_controls(warning)}", flush=True)

    def turn_done(self, status, detail=""):
        if status == "cancelled":
            print("\n(cancelled)")
        elif status == "lost":
            print(f"  ! connection lost: {strip_controls(detail)}")
        elif status in ("busy", "error"):
            print(f"  ! {strip_controls(detail)}")


TERMINAL = Terminal()


def Approvals(path: str = APPROVE_SOCK) -> session.Approvals:
    """Broker approvals asked on this terminal."""
    return session.Approvals(path, TERMINAL)


def butler_answer(butler: Butler, ev: dict) -> dict:
    """Check, ask (unless read-only) and run one owner-account action; the result for agentd."""
    return Session(TERMINAL, butler=butler).butler_answer(ev)


def run(new: bool = False, path: str = CHAT_SOCK, approve_path: str = APPROVE_SOCK) -> int:
    s = Session(TERMINAL, path, approve_path)
    try:
        s.connect()
        st = s.status()
    except Unavailable as e:
        sys.exit(str(e))
    if not st.get("installed"):
        print("Claude Code is not installed for the agent. Run the setup again.")
        return 1
    if not st.get("logged_in"):
        print("The agent is not signed in to Claude yet. Run once:  sudo tuxbutler-login")
        return 1
    if new:
        s.new()
    try:
        import readline  # noqa: F401  line editing for input()
    except ImportError:
        pass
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
        if text == "/help":
            print(HELP)
            continue
        try:
            if text == "/new":
                s.new()
                print("New conversation.")
                continue
            s.turn(text)
        except Unavailable as e:
            sys.exit(str(e))
