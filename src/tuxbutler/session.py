"""The owner's side of a chat, without any UI: turns over chat.sock, broker approvals over
approve.sock, butler actions run in-process as the owner (spec §4.3, concept-butler §5).

Front ends (`tuxbutler chat`, `tuxbutler-app`) subclass `UI` and get called back. `UI.ask`
answers with True/False/None (blocking, the terminal) or a concurrent.futures.Future
(the desktop app, resolved later from its main loop). Nothing here ever approves by itself.
"""

from __future__ import annotations

import os
import queue
import socket
import threading
from concurrent.futures import CancelledError, Future, InvalidStateError
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field

from . import updater
from .butler import READ, Butler, Rejected
from .client import Client, access_hint
from .display import args_line, tool_line
from .protocol import BUTLER_MAX_LINE, ProtocolError

CHAT_SOCK = "/run/tuxbutler/chat.sock"
APPROVE_SOCK = "/run/tuxbutler/approve.sock"
# Elevated approval: the broker's polkit check may take 120 s (the owner types a password).
PASSWORD_WAIT = 150
# Bare words too: people type "exit", the agent cannot close the chat and would only
# answer with a hint (round 4: it suggested "/exit or Ctrl-C twice").
EXIT_WORDS = {"/exit", "/quit", "exit", "quit"}
NO_PROMPT = "no password prompt available: run this from the desktop session"
# pkcheck's exit codes (man pkcheck) and the broker's own details, said for the owner.
POLKIT_CAUSES = {
    "pkcheck exit 1": "password wrong or not allowed",
    "pkcheck exit 2": "no password dialog came: no polkit agent for this session",
    "pkcheck exit 3": "password dialog closed",
    "password prompt timed out": "password dialog not answered within 120 s",
}


class Unavailable(Exception):
    """chat.sock cannot be reached; the message says what the owner can do."""


@dataclass
class Prompt:
    """One question to the owner. `kind`: broker | elevated | butler."""
    kind: str
    title: str
    args: str = ""
    command: str = ""
    reason: str = ""
    diff: str = ""
    request: str = ""
    expires_in: int | None = None
    handle: object = field(default=None, compare=False)  # for the front end (e.g. its card)


class UI:
    """Callbacks from the session. May be called from worker threads."""

    # False for a front end whose ask() blocks on the terminal: then the session asks only
    # from the turn's own thread, where Ctrl-C arrives (no second question in parallel).
    parallel_ask = True

    def text(self, text: str) -> None: ...
    def tool(self, line: str) -> None: ...
    def error(self, text: str) -> None: ...
    def note(self, text: str) -> None: ...

    def ask(self, prompt: Prompt):
        """True = allow, False = deny, None = no answer; or a Future of one of these."""
        return False

    def decided(self, prompt: Prompt, result: str, warning: str = "") -> None: ...
    def turn_done(self, status: str, detail: str = "") -> None: ...


def resolve(answer, stop: threading.Event | None = None, tick: float = 0.2):
    """The owner's answer, waiting on a Future if needed. None if stopped or cancelled."""
    if not isinstance(answer, Future):
        return answer
    while True:
        try:
            return answer.result(timeout=tick)
        except FutureTimeout:
            if stop is not None and stop.is_set():
                answer.cancel()
                return None
        except CancelledError:
            return None


def should_notify(kind: str, window_active: bool) -> bool:
    """Desktop notification: an approval always (a card can sit below the visible part of
    the chat), an answer only when the owner is elsewhere."""
    return kind == "approval" or (not window_active and kind == "turn_done")


def broker_prompt(p: dict) -> Prompt:
    if p.get("tier") == "elevated":
        args = p.get("args") or {}
        return Prompt("elevated", "Administrator command requested", command=str(args.get("command", "")),
                      reason=str(p.get("reason") or args.get("reason") or ""), request=p["request"],
                      expires_in=p.get("expires_in"))
    return Prompt("broker", str(p.get("action")), args=args_line(p.get("args")), request=p["request"],
                  expires_in=p.get("expires_in"))


class Approvals:
    """Asks the owner about new pending broker requests. Safe to call from several threads:
    an overlapping check is skipped, answers given later (Futures) are sent on their own
    connection."""

    def __init__(self, path: str, ui: UI):
        self.path, self.ui = path, ui
        self.seen: set[str] = set()
        self.open: dict[str, tuple[Prompt, Future]] = {}  # asked, answer still outstanding
        self.client: Client | None = None
        self._lock = threading.Lock()
        self._open_lock = threading.Lock()  # `open` is also changed by the answer threads

    def check(self) -> None:
        if not self._lock.acquire(blocking=False):
            return
        try:
            try:
                if self.client is None:
                    self.client = Client(self.path, timeout=5)
                items = self.client.request("pending").get("pending", [])
                live = {p["request"] for p in items}
            except (OSError, ValueError, ProtocolError, TypeError, KeyError):
                if self.client is not None:
                    self.client.close()
                self.client = None
                return
            self.seen &= live  # only what is still pending; the set never grows without bound
            with self._open_lock:
                gone = [self.open.pop(r) for r in list(self.open) if r not in live]
            for prompt, fut in gone:
                if fut.cancel():  # unanswered and gone: expired, or decided elsewhere
                    self.ui.decided(prompt, "expired or decided elsewhere")
            for p in items:
                if p["request"] in self.seen:
                    continue
                self.seen.add(p["request"])
                prompt = broker_prompt(p)
                try:
                    answer = self.ui.ask(prompt)
                except KeyboardInterrupt:
                    # Ctrl-C at the question: a clear no, so the request does not hang on.
                    if not self.decide(self.client, prompt, False):
                        self.client = None
                    raise
                if isinstance(answer, Future):
                    with self._open_lock:
                        self.open[prompt.request] = (prompt, answer)
                    answer.add_done_callback(lambda f, pr=prompt: self._answered_later(pr, f))
                    continue
                if answer is None:
                    continue
                if not self.decide(self.client, prompt, answer):
                    self.client = None
                    return
        finally:
            self._lock.release()

    def _answered_later(self, prompt: Prompt, fut: Future) -> None:
        if fut.cancelled():
            return
        answer = fut.result()
        if answer is None:
            return

        def send():
            with self._open_lock:
                self.open.pop(prompt.request, None)
            try:
                c = Client(self.path, timeout=5)
            except OSError as e:
                self.ui.decided(prompt, "", warning=f"approval not delivered: {e}")
                return
            try:
                self.decide(c, prompt, answer)
            finally:
                c.close()
        threading.Thread(target=send, daemon=True).start()

    def decide(self, c: Client, prompt: Prompt, ok: bool) -> bool:
        """Send one decision. False if the connection failed (reported to the UI)."""
        elevated = prompt.kind == "elevated"
        if ok and elevated:
            # The broker waits for the password dialog before it answers.
            c.sock.settimeout(PASSWORD_WAIT)
        try:
            res = c.request("approve" if ok else "deny", request=prompt.request)
            c.sock.settimeout(5)
        except (OSError, ValueError) as e:  # ValueError covers ProtocolError
            self.ui.decided(prompt, "", warning=f"approval not delivered: {e}")
            return False
        if elevated and res.get("error") == "password not confirmed":
            no_display = not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
            cause = POLKIT_CAUSES.get(res.get("polkit", ""), res.get("polkit", ""))
            hint = NO_PROMPT if no_display or res.get("polkit") == "pkcheck exit 2" else ""
            self.ui.decided(prompt, "denied: password not confirmed" + (f" ({cause})" if cause else ""), hint)
            return True
        status = res.get("status", res.get("error"))
        if status == "unknown":
            status = "expired or decided elsewhere"
        self.ui.decided(prompt, str(status))
        return True


class Session:
    """One owner's conversation with the agent. `turn()` blocks: run it off any UI thread."""

    def __init__(self, ui: UI, path: str = CHAT_SOCK, approve_path: str = APPROVE_SOCK,
                 butler: Butler | None = None, tick: float = 1.0):
        self.ui, self.path, self.approve_path, self.tick = ui, path, approve_path, tick
        self._butler = butler
        self.stop_event = threading.Event()
        self.approvals = Approvals(approve_path, ui)
        self.chat: Client | None = None
        self.busy = False
        self._io = threading.Lock()  # one request at a time on chat.sock

    @property
    def butler(self) -> Butler:
        if self._butler is None:
            self._butler = Butler()
        return self._butler

    # --- chat.sock ----------------------------------------------------------------------
    def connect(self) -> Client:
        try:
            c = Client(self.path, max_line=BUTLER_MAX_LINE)
        except PermissionError:
            raise Unavailable("No access: " + access_hint()) from None
        except (FileNotFoundError, ConnectionRefusedError):
            raise Unavailable("The tuxbutler agent is not running.") from None
        try:
            hello = c.hello()
        except (OSError, ValueError) as e:
            c.close()
            raise Unavailable(f"Agent refused the connection: {e}") from None
        if hello.get("type") != "hello":
            c.close()
            raise Unavailable(f"Agent refused the connection: {hello.get('error')}")
        self.chat = c
        return c

    def _request(self, type: str) -> dict:
        with self._io:
            if self.chat is None:
                self.connect()
            try:
                return self.chat.request(type)
            except (OSError, ValueError):
                self.chat = None
                self.connect()
                return self.chat.request(type)

    def status(self) -> dict:
        """installed / logged_in of the agent backend."""
        return self._request("status")

    def new(self) -> None:
        self._request("new")

    def close(self) -> None:
        if self.chat is not None:
            self.chat.close()
            self.chat = None

    # --- a turn -------------------------------------------------------------------------
    def stop(self) -> None:
        """Cancel the running turn (the desktop's Stop, the terminal's Ctrl-C). Thread-safe."""
        if not self.busy:
            return
        self.stop_event.set()
        c = self.chat
        if c is not None:
            try:
                c.sock.shutdown(socket.SHUT_WR)  # closing our side ends the turn on the agent
            except OSError:
                pass

    def turn(self, text: str) -> str:
        """Send one message and wait for the answer, asking approvals meanwhile.
        Returns ok | busy | cancelled | lost | error (also passed to `UI.turn_done`).
        Raises Unavailable only before the turn starts; once it runs, `turn_done` always
        comes, or the front end would stay busy for good."""
        with self._io:
            if self.chat is None:
                self.connect()
            c = self.chat
            self.stop_event.clear()
            self.busy = True
            try:
                status, detail = self._turn(c, text)
            except Exception as e:  # a bug must not leave the turn open
                status, detail = "error", f"internal error: {type(e).__name__}: {e}"
                self.stop_event.set()
                try:
                    c.sock.shutdown(socket.SHUT_WR)  # end the turn on the agent too
                except OSError:
                    pass
                c.close()
                self.chat = None
            finally:
                self.busy = False
        self.ui.turn_done(status, detail)
        return status

    def _turn(self, c: Client, text: str) -> tuple[str, str]:
        box: dict = {}
        calls: queue.Queue = queue.Queue()

        def on_event(ev):
            # Butler questions are answered on the turn's thread, so a stop reaches them.
            kind = ev.get("event")
            if kind == "butler":
                calls.put(ev)
            elif kind == "text":
                self.ui.text(ev.get("text", ""))
            elif kind == "tool":
                self.ui.tool(tool_line(ev))
            elif kind == "error":
                self.ui.error(str(ev.get("text")))

        def run():
            try:
                box["res"] = c.request("chat", on_event=on_event, text=text)
            except (OSError, ValueError) as e:
                box["err"] = e

        t = threading.Thread(target=run, daemon=True)
        t.start()
        try:
            while t.is_alive() and not self.stop_event.is_set():
                try:
                    ev = calls.get(timeout=self.tick)
                except queue.Empty:
                    if t.is_alive() and not self.stop_event.is_set():
                        self.approvals.check()
                    continue
                result = self.butler_answer(ev)
                if result is None:
                    continue  # stopped while asking
                try:
                    c.send("butler_result", call=ev.get("call"), result=result)
                except (OSError, ValueError):
                    pass  # connection gone; the chat thread reports it
        except KeyboardInterrupt:
            self.stop_event.set()
        if self.stop_event.is_set():
            try:
                c.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            t.join(10)
            c.close()
            self.chat = None
            self._reconnect()
            return "cancelled", ""
        res = box.get("res") or {}
        status = res.get("status")
        if "err" in box:
            c.close()
            self.chat = None
            self._reconnect()
            return "lost", str(box["err"])
        if status == "busy":
            return "busy", "The agent is busy with another chat. Try again in a moment."
        if res.get("type") == "error" or status not in ("ok", None):
            return "error", str(res.get("error") or status)
        return "ok", ""

    def _reconnect(self) -> None:
        try:
            self.connect()
        except Unavailable:
            self.chat = None  # the next turn or status tries again and reports it

    def butler_answer(self, ev: dict) -> dict | None:
        """Check, ask (unless read-only) and run one owner-account action; the result for
        agentd. None if the turn was stopped while asking (nothing ran, nothing to send)."""
        butler = self.butler
        try:
            req = butler.classify(ev.get("action"), ev.get("args"))
        except Rejected as e:
            self.ui.note(f"butler refused: {e}")
            return {"status": "rejected", "error": str(e)}
        if req.tier == READ:
            self.ui.note(f"butler: {req.summary}")
            return butler.run(req)
        prompt = Prompt("butler", req.summary, diff=req.diff or "", request=str(ev.get("call", "")))
        # While this card waits, broker requests from a parallel tool call still need theirs.
        # A blocking (terminal) front end asks them after this one, from the turn's thread.
        waiting = threading.Event()
        if self.ui.parallel_ask:
            threading.Thread(target=self._poll_approvals, args=(waiting,), daemon=True).start()
        try:
            answer = resolve(self.ui.ask(prompt), self.stop_event)
        finally:
            waiting.set()
        if answer is None:
            self.ui.decided(prompt, "not answered (stopped)")
            return None
        if not answer:
            self.ui.decided(prompt, "denied")
            return {"status": "denied"}
        try:
            res = butler.run(req)
        except OSError as e:  # e.g. the owner log is not writable
            res = {"status": "failed", "error": str(e)}
        self.ui.decided(prompt, f"{res.get('status')}{': ' + res['error'] if res.get('error') else ''}")
        return res

    def _poll_approvals(self, done: threading.Event) -> None:
        """Broker approvals every tick until `done`; in the app each shows as its own card.
        Not used for a blocking front end (UI.parallel_ask False)."""
        while not done.wait(self.tick) and not self.stop_event.is_set():
            try:
                self.approvals.check()
            except Exception:  # never take the butler question down with it
                pass

    # --- update notice ----------------------------------------------------------------
    def announce_update(self, status_path: str = updater.STATUS_PATH) -> bool:
        """Once per update result: tell the owner it ran (updated, rolled back, failed).
        What was shown is remembered in the owner's state dir, next to the butler log."""
        status = updater.read_status(status_path)
        if not status or status.get("result") not in updater.NOTIFY_RESULTS:
            return False
        text = updater.notice_text(status)
        stamp = str(status.get("time", ""))[:40]
        seen_path = os.path.join(os.path.dirname(self.butler.log_path), "update-seen")
        try:
            with open(seen_path, encoding="utf-8") as f:
                if f.read(64).strip() >= stamp:
                    return False
        except OSError:
            pass
        if not text:
            return False
        self.ui.note(text)
        try:
            os.makedirs(os.path.dirname(seen_path), mode=0o700, exist_ok=True)
            with open(seen_path, "w", encoding="utf-8") as f:
                f.write(stamp + "\n")
        except OSError:
            pass  # shown again next time; better than never
        return True

    # --- approve.sock and the owner log, outside turns --------------------------------
    def audit_tail(self, n: int = 50) -> list[dict]:
        """The broker's recent audit records (what `tuxbutler log` shows)."""
        try:
            with Client(self.approve_path, timeout=5) as c:
                res = c.request("audit_tail", n=n)
        except PermissionError:
            raise Unavailable("No access: " + access_hint()) from None
        except OSError:
            raise Unavailable("The broker is not running.") from None
        if res.get("type") == "error" or res.get("status") not in ("ok", None):
            raise Unavailable(str(res.get("error") or res.get("status")))
        return res.get("records", [])


def card_failed(butler: Butler, prompt: Prompt, fut: Future, exc: BaseException) -> str:
    """A front end could not show an approval question (e.g. building the card raised).
    The answer is no, so nothing waits for a click that cannot come; the owner log keeps
    a record; the returned text is for the chat view."""
    set_result(fut, False)
    error = f"{type(exc).__name__}: {exc}"
    try:
        butler.log_problem(f"approval card could not be shown, answered no: {prompt.title}", error)
        logged = ""
    except OSError as e:
        logged = f" (not logged: {e.strerror or e})"
    return f"An approval question could not be shown and was answered no: {prompt.title} ({error}){logged}"


def set_result(fut: Future, value) -> bool:
    """Resolve a Future from the UI; False if it was cancelled meanwhile (expired, stopped)."""
    try:
        fut.set_result(value)
        return True
    except InvalidStateError:
        return False
