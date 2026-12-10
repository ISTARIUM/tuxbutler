"""Broker core: whitelist, approvals, execution, audit (spec §5.3). Transport-free, so it is testable."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import sys
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from .actions import ACTIONS, CHANGE, CONFIRM, NEVER, READ, Action, Param
from .audit import AuditLog
from .executor import Runner, execute
from .peer import Peer, Policy
from .settings import RETENTION_DAYS, Settings
from .validate import ValidationError

CONFIRM_TTL = 15 * 60
MAX_PENDING = 5  # more open approvals only invite blind approving (spec §7)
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
        s = json.dumps(args, ensure_ascii=True)
    except (TypeError, ValueError):
        s = repr(args)
    return s[:500]


def _check(action: Action, args) -> tuple[dict, str]:
    clean = action.validate(args)
    return clean, action.tier_for(clean)


class Broker:
    def __init__(self, audit: AuditLog, policy: Policy, runner: Runner | None = None,
                 snapshotter: Snapshotter | None = None, actions: dict[str, Action] | None = None,
                 confirm_ttl: float = CONFIRM_TTL, settings: Settings | None = None,
                 max_pending: int = MAX_PENDING):
        self.audit = audit
        self.policy = policy
        self.runner = runner or Runner()
        self.snapshotter = snapshotter or Snapshotter()
        self.settings = settings or Settings(None)
        self.actions = {**ACTIONS, **self._internal_actions()} if actions is None else actions
        self.ttl = confirm_ttl
        self.max_pending = max_pending
        self.pending: dict[str, Pending] = {}
        self._change_lock = asyncio.Lock()
        self.clock = time.monotonic

    def _internal_actions(self) -> dict[str, Action]:
        # Shortening the retention deletes audit history: the agent may only ask for it.
        a = Action("audit.retention", CONFIRM, None, {"days": Param(RETENTION_DAYS)},
                   run=lambda a: self.set_retention(a["days"]))
        return {a.name: a}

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
            # Validation asks systemd and apt: keep that off the event loop.
            clean, tier = await asyncio.to_thread(_check, action, args)
        except ValidationError as e:
            return self._reject(rid, peer, name, str(e), _raw(args))
        if tier == NEVER:
            return self._reject(rid, peer, name, "protected", clean)

        approver = approved_at = None
        if tier == CONFIRM:
            if len(self.pending) >= self.max_pending:
                return self._reject(rid, peer, name, "too many requests waiting for approval", clean)
            status, approver = await self._await_approval(rid, peer, action, clean, emit)
            if status != "approved":
                return {"status": status, "request": rid}
            approved_at = self.clock()
        try:
            return await self._execute(rid, peer, action, args, clean, tier, approver, approved_at)
        except Exception as e:  # never leave a request without answer and final record
            print(f"broker: {action.name} {rid}: {e!r}", file=sys.stderr)
            self._log(rid, peer, action.name, "error", args=clean, tier=tier, approver=approver,
                      reason=type(e).__name__)
            return {"status": "error", "request": rid, "error": "internal error"}

    async def _await_approval(self, rid, peer, action, args, emit) -> tuple[str, str | None]:
        loop = asyncio.get_running_loop()
        p = Pending(rid, action, args, peer, time.time() + self.ttl, loop.create_future())
        self.pending[rid] = p
        try:
            self._log(rid, peer, action.name, "pending", args=args, tier=CONFIRM)
            if emit:
                await emit({"type": "event", "event": "pending", "request": rid,
                            "expires_in": int(self.ttl)})
            return await asyncio.wait_for(asyncio.shield(p.decision), self.ttl)
        except TimeoutError:
            self._log(rid, peer, action.name, "expired", args=args, tier=CONFIRM)
            return "expired", None
        finally:
            self.pending.pop(rid, None)

    async def _execute(self, rid, peer, action, raw_args, args, tier, approver, approved_at) -> dict:
        lock = self._change_lock if tier != READ else contextlib.nullcontext()
        async with lock:
            if tier != READ:
                # The system may have changed while this waited for approval or for the lock:
                # an approval is only good for what the owner saw, and only for the TTL.
                if approved_at is not None and self.clock() - approved_at > self.ttl:
                    self._log(rid, peer, action.name, "expired", args=args, tier=tier,
                              approver=approver, reason="approval went stale while queued")
                    return {"status": "expired", "request": rid}
                try:
                    now_args, now_tier = await asyncio.to_thread(_check, action, raw_args)
                except ValidationError as e:
                    now_args, now_tier = None, str(e)
                if (now_args, now_tier) != (args, tier):
                    self._log(rid, peer, action.name, "rejected", args=args, tier=tier,
                              approver=approver, reason="system state changed, request again")
                    return {"status": "rejected", "request": rid,
                            "error": "system state changed, request again"}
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

    async def drain(self) -> None:
        """Wait until no change action is running (shutdown: never cut apt off mid-way)."""
        async with self._change_lock:
            pass

    # --- audit retention ----------------------------------------------------

    def set_retention(self, days: int) -> str:
        days = self.settings.set_retention_days(days)
        removed = self.audit.purge(days)
        return f"audit log kept for {days} days; {len(removed)} older day file(s) deleted"

    def purge_audit(self) -> list[str]:
        return self.audit.purge(self.settings.retention_days)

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

    def owner_set_retention(self, peer: Peer, days) -> dict:
        """The owner sets the retention directly on approve.sock; audited like an action."""
        rid = secrets.token_hex(6)
        if not self.policy.may_approve(peer):
            return self._reject(rid, peer, "audit.retention", "approver not allowed")
        try:
            days = RETENTION_DAYS(days)
        except ValidationError as e:
            return self._reject(rid, peer, "audit.retention", str(e), _raw(days))
        who = self.policy.name_of(peer)
        out = self.set_retention(days)
        self._log(rid, peer, "audit.retention", "ok", args={"days": days}, tier=CONFIRM,
                  approver=who, exit=0)
        return {"status": "ok", "request": rid, "days": days, "output": out}
