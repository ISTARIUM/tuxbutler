"""tuxbutler-brokerd: root daemon serving broker.sock and approve.sock (spec §4.2, §4.3)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import grp
import os
import signal
import sys

from .audit import AuditLog
from .broker import Broker, proc_start_time
from .settings import Settings
from .peer import AGENT_USER, APPROVER_GROUP, Peer, Policy, peer_of
from .protocol import MAX_LINE, PROTOCOL_VERSION, ProtocolError, decode, encode
from .validate import IntRange, ValidationError

RUNDIR = "/run/tuxbutler"
AUDIT_DIR = "/var/log/tuxbutler"
SETTINGS_PATH = "/var/lib/tuxbutler-broker/settings.json"
PURGE_INTERVAL = 3600
BROKER, APPROVE = "broker", "approve"
_TAIL = IntRange("n", 1, 500)


async def dispatch(broker: Broker, kind: str, peer: Peer, msg: dict, emit,
                   peer_start: int | None = None, gone=None) -> dict:
    t = msg["type"]
    if t == "hello":
        if msg.get("version") != PROTOCOL_VERSION:
            return {"type": "error", "error": f"protocol version {PROTOCOL_VERSION} required"}
        return {"type": "hello", "version": PROTOCOL_VERSION, "server": "tuxbutler-brokerd"}
    if kind == BROKER and t == "call":
        return {"type": "result", **await broker.call(peer, msg.get("action"), msg.get("args"), emit)}
    if kind == APPROVE:
        if t == "pending":
            return {"type": "result", "status": "ok", "pending": broker.list_pending()}
        if t in ("approve", "deny"):
            return {"type": "result", **await broker.decide_async(
                peer, msg.get("request"), t == "approve", peer_start)}
        if t == "audit_tail":
            try:
                n = _TAIL(msg.get("n", 20))
            except ValidationError as e:
                return {"type": "error", "error": str(e)}
            return {"type": "result", "status": "ok", "records": broker.audit.tail(n)}
        if t == "retention":
            return {"type": "result", "status": "ok", "days": broker.settings.retention_days}
        if t == "retention_set":
            return {"type": "result", **broker.owner_set_retention(peer, msg.get("days"))}
        # Recipes: only here, never on broker.sock, so the agent cannot start one.
        if t == "recipe_plan":
            return {"type": "result", **await broker.recipe_plan(peer, msg.get("name"),
                                                                 msg.get("options"))}
        if t == "recipe_run":
            return {"type": "result", **await broker.recipe_run(
                peer, msg.get("name"), msg.get("options"), msg.get("plan_hash"), peer_start, emit,
                gone)}
    return {"type": "error", "error": f"unknown request type: {t}"}


def make_handler(broker: Broker, kind: str):
    allowed = broker.policy.may_call if kind == BROKER else broker.policy.may_approve

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        wlock = asyncio.Lock()
        tasks: set[asyncio.Task] = set()
        closed = asyncio.Event()  # the client hung up; a running recipe stops at its next step

        async def send(msg: dict):
            async with wlock:
                writer.write(encode(msg))
                await writer.drain()

        peer = peer_of(writer.get_extra_info("socket"))
        # Taken at connect time: polkit later checks exactly this process, not a reused pid.
        peer_start = proc_start_time(peer.pid) if kind == APPROVE else None
        try:
            if not allowed(peer):
                broker._log(None, peer, f"connect:{kind}", "rejected", reason="peer not allowed")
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

                async def run(msg=msg):
                    async def emit(ev):
                        await send({"id": msg["id"], **ev})
                    try:
                        reply = await dispatch(broker, kind, peer, msg, emit, peer_start, closed.is_set)
                    except Exception as e:  # the client must never wait forever
                        print(f"brokerd: {msg.get('type')}: {e!r}", file=sys.stderr)
                        reply = {"type": "error", "error": "internal error"}
                    with contextlib.suppress(ConnectionError, BrokenPipeError):
                        await send({"id": msg["id"], **reply})

                task = asyncio.create_task(run())
                tasks.add(task)
                task.add_done_callback(tasks.discard)
        except (ConnectionError, BrokenPipeError):
            pass
        finally:
            closed.set()
            # Pending confirm requests stay alive: an approved action still runs and is audited.
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            writer.close()

    return handle


async def start_servers(broker: Broker, rundir: str, agent_gid: int | None = None,
                        approver_gid: int | None = None):
    """Bind both sockets. Mode 0660, group = the only group allowed in (checked again via SO_PEERCRED)."""
    servers = []
    for kind, gid in ((BROKER, agent_gid), (APPROVE, approver_gid)):
        path = os.path.join(rundir, f"{kind}.sock")
        if os.path.exists(path):
            os.unlink(path)
        old = os.umask(0o177)
        try:
            srv = await asyncio.start_unix_server(make_handler(broker, kind), path, limit=MAX_LINE)
        finally:
            os.umask(old)
        if gid is not None:
            os.chown(path, 0, gid)
        os.chmod(path, 0o660)
        servers.append(srv)
    return servers


async def _amain(args) -> int:
    policy = Policy.from_system()
    os.makedirs(args.audit, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(args.settings), mode=0o700, exist_ok=True)
    broker = Broker(AuditLog(args.audit), policy, settings=Settings(args.settings))
    agent_gid = grp.getgrnam(AGENT_USER).gr_gid
    servers = await start_servers(broker, args.rundir, agent_gid, policy.approver_gid)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    purger = asyncio.create_task(_purge_loop(broker))
    print(f"tuxbutler-brokerd listening in {args.rundir}", file=sys.stderr)
    await stop.wait()
    for srv in servers:
        srv.close()
    purger.cancel()
    # A running apt/dpkg must finish: the unit has KillMode=mixed and a long stop timeout.
    await broker.drain()
    return 0


async def _purge_loop(broker: Broker):
    """Delete audit day files past the retention period, at start and then hourly."""
    while True:
        try:
            removed = await asyncio.to_thread(broker.purge_audit)
        except OSError as e:
            print(f"audit: purge failed: {e}", file=sys.stderr)
            removed = []
        if removed:
            print(f"audit: deleted {len(removed)} expired day file(s)", file=sys.stderr)
        await asyncio.sleep(PURGE_INTERVAL)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tuxbutler-brokerd")
    ap.add_argument("--rundir", default=RUNDIR)
    ap.add_argument("--audit", default=AUDIT_DIR, help="audit log directory")
    ap.add_argument("--settings", default=SETTINGS_PATH)
    args = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("tuxbutler-brokerd must run as root", file=sys.stderr)
        return 1
    try:
        grp.getgrnam(APPROVER_GROUP)
    except KeyError:
        print(f"group {APPROVER_GROUP} missing (run the installer)", file=sys.stderr)
        return 1
    return asyncio.run(_amain(args))
