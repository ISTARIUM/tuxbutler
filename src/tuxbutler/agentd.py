"""tuxbutler-agentd: the agent daemon (spec §4.2, §11). Runs as user tuxbutler in the sandbox.

Owns chat.sock (systemd socket activation, group tuxbutler-users) and runs one Claude Code
turn per chat message, with the broker actions as MCP tools. One turn at a time.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import socket
import sys

from .peer import Peer, Policy, peer_of
from .protocol import MAX_LINE, PROTOCOL_VERSION, ProtocolError, decode, encode

CHAT_SOCK = "/run/tuxbutler/chat.sock"
STATE_DIR = "/var/lib/tuxbutler"
MCP_BIN = "/usr/lib/tuxbutler/bin/tuxbutler-mcp"
MAX_TEXT = 8000
TURN_TIMEOUT = 45 * 60  # a confirm action may wait 15 minutes for the owner
TOOLS = ("Bash", "Read", "Glob", "Grep", "WebSearch", "WebFetch")

SYSTEM_PROMPT = """\
You are tuxbutler, the administrator of this Ubuntu computer. The person chatting with you
owns it and usually knows little about Linux. Answer in their language, in plain words, short.

How you work:
1. All system changes go through the tuxbutler tools (mcp__tuxbutler__*). You have no root,
   no sudo and no password, and you never ask the user for one.
2. You cannot read the user's files (home directories, USB drives are locked for you). Never
   ask the user to paste file contents or passwords.
3. Read-only tools you use freely. Before a change, say in one sentence what you will do.
4. Some actions need the owner's approval. The chat program then shows a separate approval
   question on this computer; tell the user to answer it there. You can never approve
   anything yourself, and a "yes" in the chat is not an approval.
5. For desktop apps prefer Flathub (source=flatpak), then the Snap Store, then apt.
6. Bash runs in your own sandbox as user tuxbutler: fine for looking around (uname,
   lsb_release, ip a), useless for changes.
7. Never touch partitions, boot entries, Secure Boot or other operating systems.
8. The chat is a plain terminal: no Markdown (no **, no tables, no headings), no emojis.
   Short paragraphs and numbered lines only.
9. Offer a pending change once. Do not repeat the offer at the end of every answer; the user
   will ask when they want it.
10. Do not mention your own tool logs, warnings or sandbox details unless they matter to the user.
11. Facts about yourself, do not guess beyond them. The chat program: /exit (or exit) quits,
   /new starts a new conversation, /help shows help, Ctrl-D quits, Ctrl-C stops the current
   answer. You cannot close the chat yourself. Your change log: the owner types
   "tuxbutler log" in a terminal, no password needed; you cannot read it. Your services are
   tuxbutler-brokerd and tuxbutler-agentd.
12. A change the user stopped stays stopped. Never repeat or finish it on your own; check the
   state, tell the user, and ask before trying again.
"""

# Prepended to the next message after Ctrl-C: the killed turn left a dangling tool call in
# the session, and the model otherwise picked the change up again unasked (laptop round 3).
STOPPED_NOTE = (
    "[Note from the chat program: the user stopped your previous answer with Ctrl-C. A change "
    "you had started may have finished anyway. Do not repeat or continue it unless the user "
    "asks for it in this message: check the current state first and tell the user.]\n\n")


class ClaudeCode:
    """Backend v1: Claude Code headless with session resume (spec §11.1). Provider seam."""

    name = "claude-code"

    def __init__(self, binary: str, workdir: str, mcp_bin: str = MCP_BIN, model: str | None = None):
        self.binary, self.workdir, self.mcp_bin, self.model = binary, workdir, mcp_bin, model

    def argv(self, session: str | None) -> list[str]:
        mcp = {"mcpServers": {"tuxbutler": {"command": self.mcp_bin, "args": []}}}
        argv = [self.binary, "-p", "--output-format", "stream-json", "--verbose",
                "--mcp-config", json.dumps(mcp), "--strict-mcp-config",
                "--tools", *TOOLS, "--allowedTools", "mcp__tuxbutler", *TOOLS,
                "--append-system-prompt", SYSTEM_PROMPT]
        if session:
            argv += ["--resume", session]
        if self.model:
            argv += ["--model", self.model]
        return argv

    def env(self) -> dict:
        env = dict(os.environ)
        env["PATH"] = os.path.dirname(self.binary) + ":/usr/local/bin:/usr/bin:/bin"
        env["MCP_TOOL_TIMEOUT"] = str((TURN_TIMEOUT - 60) * 1000)
        env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"  # /new must really start fresh
        return env

    async def status(self) -> dict:
        if not os.access(self.binary, os.X_OK):
            return {"installed": False, "logged_in": False}
        try:
            proc = await asyncio.create_subprocess_exec(
                self.binary, "auth", "status", stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, env=self.env(), cwd=self.workdir)
            out, _ = await asyncio.wait_for(proc.communicate(), 30)
            logged_in = bool(json.loads(out).get("loggedIn"))
        except (OSError, ValueError, TimeoutError, AttributeError):
            logged_in = False
        return {"installed": True, "logged_in": logged_in}

    async def turn(self, text: str, session: str | None, emit) -> str | None:
        """Run one turn, stream text and tool use to `emit`, return the session id."""
        proc = await asyncio.create_subprocess_exec(
            *self.argv(session), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, env=self.env(), cwd=self.workdir,
            limit=16 * 1024 * 1024, start_new_session=True)
        proc.stdin.write(text.encode())
        proc.stdin.close()
        new_session, got_result = None, False
        try:
            async for line in proc.stdout:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(ev, dict):
                    continue
                new_session = ev.get("session_id") or new_session
                if ev.get("type") == "assistant":
                    for block in (ev.get("message") or {}).get("content") or []:
                        if block.get("type") == "text" and block.get("text"):
                            await emit({"event": "text", "text": block["text"]})
                        elif block.get("type") == "tool_use":
                            await emit({"event": "tool", "tool": block.get("name"),
                                        "input": block.get("input")})
                elif ev.get("type") == "result":
                    got_result = True
                    if ev.get("is_error") or ev.get("subtype") != "success":
                        await emit({"event": "error",
                                    "text": str(ev.get("result") or ev.get("subtype"))})
            err = await proc.stderr.read()
            rc = await proc.wait()
        except BaseException:
            _kill(proc)
            raise
        if not got_result:
            tail = err.decode(errors="replace").strip()[-500:]
            await emit({"event": "error", "text": f"agent stopped (exit {rc}) {tail}".strip()})
        return new_session


def _kill(proc) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


class Agent:
    def __init__(self, backend, policy: Policy, state_dir: str):
        self.backend, self.policy = backend, policy
        self.sessions_path = os.path.join(state_dir, "sessions.json")
        self.lock = asyncio.Lock()
        self.stopped: set[int] = set()  # owners whose last turn was cancelled
        try:
            with open(self.sessions_path) as f:
                self.sessions = {int(k): v for k, v in json.load(f).items()}
        except (OSError, ValueError, AttributeError):
            self.sessions = {}

    def _save(self) -> None:
        tmp = self.sessions_path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.sessions, f)
        os.replace(tmp, self.sessions_path)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        async def send(msg: dict):
            writer.write(encode(msg))
            await writer.drain()

        peer = peer_of(writer.get_extra_info("socket"))
        try:
            # Same people who may approve: the owner group, never the agent itself.
            if not self.policy.may_approve(peer):
                await send({"id": None, "type": "error", "error": "not allowed"})
                return
            while True:
                try:
                    line = await reader.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    await send({"id": None, "type": "error", "error": "message too long"})
                    return
                if not line:
                    return
                try:
                    msg = decode(line)
                except ProtocolError as e:
                    await send({"id": None, "type": "error", "error": str(e)})
                    continue
                reply = await self.dispatch(peer, msg, reader, send)
                if reply is not None:
                    await send({"id": msg["id"], **reply})
        except (ConnectionError, BrokenPipeError):
            pass
        finally:
            writer.close()

    async def dispatch(self, peer: Peer, msg: dict, reader, send) -> dict | None:
        t, mid = msg["type"], msg["id"]
        if t == "hello":
            if msg.get("version") != PROTOCOL_VERSION:
                return {"type": "error", "error": f"protocol version {PROTOCOL_VERSION} required"}
            return {"type": "hello", "version": PROTOCOL_VERSION, "server": "tuxbutler-agentd",
                    "backend": self.backend.name}
        if t == "status":
            return {"type": "result", "status": "ok", **await self.backend.status()}
        if t == "new":
            self.sessions.pop(peer.uid, None)
            self.stopped.discard(peer.uid)
            self._save()
            return {"type": "result", "status": "ok"}
        if t == "chat":
            text = msg.get("text")
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
                return {"type": "error", "error": f"text must be 1..{MAX_TEXT} characters"}
            if self.lock.locked():
                return {"type": "result", "status": "busy"}
            async with self.lock:
                return await self._turn(peer, mid, text, reader, send)
        return {"type": "error", "error": f"unknown request type: {t}"}

    async def _turn(self, peer, mid, text, reader, send) -> dict | None:
        async def emit(ev):
            await send({"id": mid, "type": "event", **ev})

        if peer.uid in self.stopped:
            self.stopped.discard(peer.uid)
            text = STOPPED_NOTE + text
        turn = asyncio.create_task(self.backend.turn(text, self.sessions.get(peer.uid), emit))
        # Anything from the client during a turn (or EOF) cancels it.
        watch = asyncio.create_task(reader.readline())
        done, _ = await asyncio.wait({turn, watch}, timeout=TURN_TIMEOUT,
                                     return_when=asyncio.FIRST_COMPLETED)
        if turn not in done:
            turn.cancel()
            watch.cancel()
            await asyncio.gather(turn, watch, return_exceptions=True)
            self.stopped.add(peer.uid)
            if watch in done and not watch.result():
                return None  # client gone
            return {"type": "result", "status": "cancelled"}
        watch.cancel()
        await asyncio.gather(watch, return_exceptions=True)
        try:
            session = turn.result()
        except Exception as e:
            print(f"agentd: turn failed: {e!r}", file=sys.stderr)
            return {"type": "result", "status": "error", "error": "agent failed"}
        if session:
            self.sessions[peer.uid] = session
            self._save()
        return {"type": "result", "status": "ok"}


def listen_socket(path: str) -> socket.socket:
    """The systemd-activated socket (fd 3), or bind `path` ourselves (dev and tests)."""
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1":
        return socket.socket(fileno=3)
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o660)
    s.listen()
    return s


async def serve(agent: Agent, sock: socket.socket):
    return await asyncio.start_unix_server(agent.handle, sock=sock, limit=MAX_LINE)


async def _amain(args) -> int:
    os.makedirs(args.workdir, mode=0o700, exist_ok=True)
    backend = ClaudeCode(args.claude, args.workdir, model=args.model)
    agent = Agent(backend, Policy.from_system(), args.state)
    server = await serve(agent, listen_socket(args.socket))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print("tuxbutler-agentd ready", file=sys.stderr)
    await stop.wait()
    server.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tuxbutler-agentd")
    ap.add_argument("--socket", default=CHAT_SOCK)
    ap.add_argument("--state", default=STATE_DIR)
    ap.add_argument("--workdir", default=os.path.join(STATE_DIR, "work"))
    ap.add_argument("--claude", default=os.path.join(STATE_DIR, ".local/bin/claude"))
    ap.add_argument("--model", default=os.environ.get("TUXBUTLER_MODEL") or None)
    args = ap.parse_args(argv)
    if os.geteuid() == 0:
        print("tuxbutler-agentd must not run as root", file=sys.stderr)
        return 1
    return asyncio.run(_amain(args))
