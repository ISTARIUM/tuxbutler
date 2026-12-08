"""tuxbutler-brokerd: root daemon serving broker.sock and approve.sock (spec §4.2, §4.3)."""

from __future__ import annotations

import argparse
import asyncio
import grp
import os
import signal
import sys

from .audit import AuditLog
from .broker import Broker
from .peer import AGENT_USER, APPROVER_GROUP, Peer, Policy, peer_of
from .protocol import MAX_LINE, PROTOCOL_VERSION, ProtocolError, decode, encode
from .validate import IntRange, ValidationError

RUNDIR = "/run/tuxbutler"
AUDIT_PATH = "/var/log/tuxbutler/audit.jsonl"
BROKER, APPROVE = "broker", "approve"
_TAIL = IntRange("n", 1, 500)


async def dispatch(broker: Broker, kind: str, peer: Peer, msg: dict, emit) -> dict:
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
            return {"type": "result", **broker.decide(peer, msg.get("request"), t == "approve")}
        if t == "audit_tail":
            try:
                n = _TAIL(msg.get("n", 20))
            except ValidationError as e:
                return {"type": "error", "error": str(e)}
            return {"type": "result", "status": "ok", "records": broker.audit.tail(n)}
    return {"type": "error", "error": f"unknown request type: {t}"}


def make_handler(broker: Broker, kind: str):
    allowed = broker.policy.may_call if kind == BROKER else broker.policy.may_approve

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        wlock = asyncio.Lock()
        tasks: set[asyncio.Task] = set()

        async def send(msg: dict):
            async with wlock:
                writer.write(encode(msg))
                await writer.drain()

        peer = peer_of(writer.get_extra_info("socket"))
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
                    await send({"id": msg["id"], **await dispatch(broker, kind, peer, msg, emit)})

                task = asyncio.create_task(run())
                tasks.add(task)
                task.add_done_callback(tasks.discard)
        except (ConnectionError, BrokenPipeError):
            pass
        finally:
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
    audit = AuditLog(args.audit)
    audit.prepare()
    broker = Broker(audit, policy)
    agent_gid = grp.getgrnam(AGENT_USER).gr_gid
    servers = await start_servers(broker, args.rundir, agent_gid, policy.approver_gid)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"tuxbutler-brokerd listening in {args.rundir}", file=sys.stderr)
    await stop.wait()
    for srv in servers:
        srv.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tuxbutler-brokerd")
    ap.add_argument("--rundir", default=RUNDIR)
    ap.add_argument("--audit", default=AUDIT_PATH)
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
