"""Broker core: whitelist, approvals, execution, audit (spec §5.3). Transport-free, so it is testable."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from .actions import ACTIONS, CHANGE, CONFIRM, NEVER, READ, Action
from .audit import AuditLog
from .executor import Runner, execute
from .peer import Peer, Policy
from .validate import ValidationError

CONFIRM_TTL = 15 * 60
Emit = Callable[[dict], Awaitable[None]]


class Snapshotter:
    """M3 replaces this with snapper / Timeshift. Until then no snapshot, recorded as null."""

    def pre(self, description: str) -> str | None:
        return None


@dataclass
class Pending:
    rid: str
    action: Action
    args: dict
    peer: Peer
    expires: float
    decision: asyncio.Future = field(repr=False)


def _raw(args) -> str:
    """Rejected arguments go to the audit log as a bounded string, never as structure."""
    try:
        s = json.dumps(args, ensure_ascii=False)
    except (TypeError, ValueError):
        s = repr(args)
    return s[:500]


def _check(action: Action, args) -> tuple[dict, str]:
    clean = action.validate(args)
    return clean, action.tier_for(clean)


class Broker:
    def __init__(self, audit: AuditLog, policy: Policy, runner: Runner | None = None,
                 snapshotter: Snapshotter | None = None, actions: dict[str, Action] | None = None,
                 confirm_ttl: float = CONFIRM_TTL):
        self.audit = audit
        self.policy = policy
        self.runner = runner or Runner()
        self.snapshotter = snapshotter or Snapshotter()
        self.actions = ACTIONS if actions is None else actions
        self.ttl = confirm_ttl
        self.pending: dict[str, Pending] = {}
        self._change_lock = asyncio.Lock()

    def _log(self, rid, peer, action, status, *, args=None, tier=None, **extra):
        self.audit.write({"rid": rid, "peer_uid": peer.uid, "peer_pid": peer.pid, "action": action,
                          "args": args, "tier": tier, "status": status, **extra})

    def _reject(self, rid, peer, action, reason, args=None) -> dict:
        self._log(rid, peer, action if isinstance(action, str) else _raw(action), "rejected",
                  args=args, reason=reason)
        return {"status": "rejected", "request": rid, "error": reason}

    # --- broker.sock --------------------------------------------------------

    async def call(self, peer: Peer, name, args, emit: Emit | None = None) -> dict:
        rid = secrets.token_hex(6)
        if not self.policy.may_call(peer):
            return self._reject(rid, peer, name, "peer not allowed")
        action = self.actions.get(name) if isinstance(name, str) else None
        if action is None:
            return self._reject(rid, peer, name, "unknown action", _raw(args))
        try:
            # tier_for may ask systemd for unit aliases: keep that off the event loop.
            clean, tier = await asyncio.to_thread(_check, action, args)
        except ValidationError as e:
            return self._reject(rid, peer, name, str(e), _raw(args))
        if tier == NEVER:
            return self._reject(rid, peer, name, "protected", clean)

        approver = None
        if tier == CONFIRM:
            status, approver = await self._await_approval(rid, peer, action, clean, emit)
            if status != "approved":
                return {"status": status, "request": rid}
        return await self._execute(rid, peer, action, clean, tier, approver)

    async def _await_approval(self, rid, peer, action, args, emit) -> tuple[str, str | None]:
        loop = asyncio.get_running_loop()
        p = Pending(rid, action, args, peer, time.time() + self.ttl, loop.create_future())
        self.pending[rid] = p
        self._log(rid, peer, action.name, "pending", args=args, tier=CONFIRM)
        try:
            if emit:
                await emit({"type": "event", "event": "pending", "request": rid,
                            "expires_in": int(self.ttl)})
            return await asyncio.wait_for(asyncio.shield(p.decision), self.ttl)
        except TimeoutError:
            self._log(rid, peer, action.name, "expired", args=args, tier=CONFIRM)
            return "expired", None
        finally:
            self.pending.pop(rid, None)

    async def _execute(self, rid, peer, action, args, tier, approver) -> dict:
        lock = self._change_lock if tier != READ else contextlib.nullcontext()
        async with lock:
            snap = None
            if tier in (CHANGE, CONFIRM):
                snap = self.snapshotter.pre(f"tuxbutler: {action.name} {rid}")
                self._log(rid, peer, action.name, "running", args=args, tier=tier,
                          approver=approver, snapshot=snap)
            t0 = time.monotonic()
            res = await asyncio.to_thread(execute, action, args, tier, self.runner)
        status = "ok" if res.exit == 0 else "failed"
        self._log(rid, peer, action.name, status, args=args, tier=tier, approver=approver,
                  snapshot=snap, exit=res.exit, duration_ms=int((time.monotonic() - t0) * 1000))
        return {"status": status, "request": rid, "exit": res.exit, "output": res.output}

    # --- approve.sock -------------------------------------------------------

    def list_pending(self) -> list[dict]:
        now = time.time()
        return [{"request": p.rid, "action": p.action.name, "args": p.args,
                 "requested_by": self.policy.name_of(p.peer),
                 "expires_in": max(0, int(p.expires - now))}
                for p in self.pending.values()]

    def decide(self, peer: Peer, rid, approve: bool) -> dict:
        if not self.policy.may_approve(peer):
            return self._reject(rid if isinstance(rid, str) else _raw(rid), peer,
                                "approve" if approve else "deny", "approver not allowed")
        p = self.pending.get(rid) if isinstance(rid, str) else None
        if p is None or p.decision.done():
            return {"status": "unknown", "request": rid}
        who = self.policy.name_of(peer)
        status = "approved" if approve else "denied"
        self._log(rid, peer, p.action.name, status, args=p.args, tier=CONFIRM, approver=who)
        p.decision.set_result((status, who))
        return {"status": status, "request": rid}
