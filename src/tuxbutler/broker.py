"""Broker core: whitelist, approvals, execution, audit (spec §5.3). Transport-free, so it is testable."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable

from . import recipes
from .actions import (ACTIONS, CHANGE, CONFIRM, ELEVATED, NEVER, READ, Action, Param,
                      elevated_argv)
from .audit import AuditLog
from .executor import MAX_OUTPUT, SAFE_ENV, ExecResult, Runner, execute, scrub
from .peer import Peer, Policy
from .settings import RETENTION_DAYS, Settings
from .validate import ValidationError

CONFIRM_TTL = 15 * 60
MAX_PENDING = 5  # more open approvals only invite blind approving (spec §7)
NEEDS_APPROVAL = (CONFIRM, ELEVATED)
# A recipe run whose owner client went away mid-run (audit status, run result).
ABORTED = "aborted"
CLIENT_GONE = "owner client disconnected"
Emit = Callable[[dict], Awaitable[None]]

# --- elevated (concept-butler §4) -------------------------------------------

POLKIT_ACTION = "eu.istarium.tuxbutler.elevated"
PKCHECK = "/usr/bin/pkcheck"
POLKIT_TIMEOUT = 120  # the owner types the password in this time, or it counts as no
SNAPSHOT_DIR = "/var/lib/tuxbutler-broker/snapshots"
SNAPSHOT_KEEP = 10
SNAPSHOT_TIMEOUT = 600
_SNAPSHOT_PARTS = ("-etc.tar.gz", "-pkgs.txt")
CAGE_RUNTIME = 600
# Not reachable from the cage at all: data mounts, firmware, tuxbutler's own state, the
# system bus and PID 1's private socket (no unit changes), password hashes. /run/tuxbutler
# holds approve.sock: root in the cage would pass the approver check there.
CAGE_INACCESSIBLE = ("/media", "/mnt", "/run/media", "/sys/firmware", "/etc/tuxbutler",
                     "/var/lib/tuxbutler-broker", "/run/dbus/system_bus_socket",
                     "/run/systemd/private", "/etc/shadow", "/etc/gshadow", "/run/tuxbutler",
                     # Container and snap daemons run anything as root outside the cage.
                     "/run/snapd.socket", "/run/snapd-snap.socket", "/run/docker.sock",
                     "/run/containerd", "/run/libvirt", "/var/snap/lxd/common/lxd/unix.socket")
# Visible but not writable: the ESP, tuxbutler's code, units, policies, accounts, audit.
CAGE_READONLY = ("/boot/efi", "/usr/lib/tuxbutler", "/etc/apparmor.d", "/etc/systemd/system",
                 "/var/log/tuxbutler", "/etc/polkit-1", "/etc/sudoers", "/etc/sudoers.d",
                 "/etc/passwd", "/etc/group", "/etc/audit",
                 # The second factor's own files (polkit actions, pkcheck) and the hooks that
                 # run later in the owner's session or outside the cage: loader, PAM, session
                 # and shell startup, unit dirs, cron.
                 "/usr/share/polkit-1", "/usr/bin/pkcheck", "/etc/ld.so.preload",
                 "/etc/ld.so.conf.d", "/etc/pam.d", "/etc/xdg/autostart", "/etc/profile.d",
                 "/etc/bash.bashrc", "/etc/X11/Xsession.d", "/etc/systemd/user",
                 "/usr/lib/systemd/system", "/usr/lib/systemd/user", "/run/systemd/system",
                 "/etc/cron.d", "/etc/crontab", "/var/spool/cron")
# open_by_handle_at opens files by handle past ProtectHome ("shocker"); bpf/perf read the
# memory of the owner's processes; kexec swaps the kernel.
CAGE_SYSCALLS_DENIED = ("@mount @module @clock @reboot @swap @raw-io @cpu-emulation @obsolete "
                        "open_by_handle_at name_to_handle_at bpf perf_event_open "
                        "kexec_load kexec_file_load")
# CAP_SYS_PTRACE: without it root in the cage fails the ptrace check against PID 1 and the
# owner's processes, so /proc/<pid>/root (the real mount namespace with /home) stays shut.
# CAP_DAC_READ_SEARCH: open_by_handle_at past ProtectHome. CAP_BPF/CAP_PERFMON: reading
# the owner's memory through bpf or perf.
CAGE_CAPS_DROPPED = ("CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_TIME CAP_SYS_RAWIO CAP_SYS_BOOT "
                     "CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_LINUX_IMMUTABLE CAP_SYS_PTRACE "
                     "CAP_DAC_READ_SEARCH CAP_BPF CAP_PERFMON")


def cage_argv(rid: str, command: str) -> list[str]:
    """The one place the elevated cage is defined: a transient systemd unit run as root.

    The kernel enforces every property, whatever the command says. `-` before a path
    skips it if it does not exist on this machine. Environment expansion is off, so
    `$x` in the command reaches bash unchanged instead of being replaced by systemd."""
    props = [
        f"RuntimeMaxSec={CAGE_RUNTIME}",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "InaccessiblePaths=" + " ".join(f"-{p}" for p in CAGE_INACCESSIBLE),
        "ReadOnlyPaths=" + " ".join(f"-{p}" for p in CAGE_READONLY),
        "DevicePolicy=closed",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelLogs=yes",
        "ProtectClock=yes",
        "ProtectControlGroups=yes",
        "PrivateMounts=yes",
        "NoNewPrivileges=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "ProtectProc=invisible",
        f"SystemCallFilter=~{CAGE_SYSCALLS_DENIED}",
        f"CapabilityBoundingSet=~{CAGE_CAPS_DROPPED}",
        *(f"Environment={k}={v}" for k, v in SAFE_ENV.items()),
        "WorkingDirectory=/",
    ]
    argv = ["systemd-run", f"--unit=tuxbutler-elevated-{rid}", "--wait", "--pipe", "--collect",
            "--quiet", "--service-type=exec", "--expand-environment=no"]
    for p in props:
        argv += ["-p", p]
    return [*argv, "--", *elevated_argv(command)]


def proc_start_time(pid: int) -> int | None:
    """Start time of `pid` in clock ticks (/proc/<pid>/stat field 22). With the pid it names
    one process for polkit, so a reused pid cannot stand in for the approver."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            stat = f.read().decode("ascii", "replace")
        # Field 2 (comm) may contain spaces and ')': count from the last ')'. Field 3 follows.
        return int(stat.rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


class Authorizer:
    """Second factor for `elevated`: the owner's password, asked by the polkit agent of the
    approver's desktop session. Anything but pkcheck's exit 0 counts as no."""

    def check(self, pid: int, uid: int, start: int | None = None) -> tuple[bool, str]:
        # Only the start time taken at connect names the approver; a later lookup could
        # already see a reused pid.
        if start is None:
            return False, "approver process gone"
        argv = [PKCHECK, "--action-id", POLKIT_ACTION, "--process", f"{pid},{start},{uid}",
                "--allow-user-interaction"]
        try:
            r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=SAFE_ENV, cwd="/",
                               timeout=POLKIT_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            return False, "password prompt timed out"
        except OSError as e:
            return False, f"pkcheck not runnable: {type(e).__name__}"
        return (True, "authorized") if r.returncode == 0 else (False, f"pkcheck exit {r.returncode}")


class Snapshotter:
    """M3 replaces this with snapper / Timeshift. Until then no snapshot, recorded as null."""

    def pre(self, description: str) -> str | None:
        return None


class SnapshotError(Exception):
    pass


class ElevatedSnapshotter:
    """Before every elevated command: /etc as tarball plus the dpkg selections, root-only,
    newest `keep` pairs kept. A stopgap until real filesystem snapshots (M3)."""

    def __init__(self, directory: str = SNAPSHOT_DIR, keep: int = SNAPSHOT_KEEP, etc: str = "/etc"):
        self.dir, self.keep, self.etc = directory, keep, etc

    def take(self, rid: str) -> str:
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        os.chmod(self.dir, 0o700)
        sid = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{rid}"
        etc_tar, pkgs = (os.path.join(self.dir, sid + part) for part in _SNAPSHOT_PARTS)
        parent, name = os.path.split(self.etc.rstrip("/"))
        try:
            self._run(["tar", "czf", etc_tar, "-C", parent or "/", name], subprocess.DEVNULL)
            fd = os.open(pkgs, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                self._run(["dpkg", "--get-selections"], out)
        except (OSError, subprocess.SubprocessError, SnapshotError) as e:
            for f in (etc_tar, pkgs):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(f)
            raise SnapshotError(str(e)) from e
        self.prune()
        return sid

    @staticmethod
    def _run(argv, stdout) -> None:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.DEVNULL,
                           env=SAFE_ENV, cwd="/", timeout=SNAPSHOT_TIMEOUT, check=False)
        if r.returncode != 0:
            raise SnapshotError(f"{argv[0]} exit {r.returncode}")

    def prune(self) -> list[str]:
        ids = sorted({n[:-len(part)] for n in os.listdir(self.dir) for part in _SNAPSHOT_PARTS
                      if n.endswith(part)})
        gone = ids[:-self.keep] if len(ids) > self.keep else []
        for sid in gone:
            for part in _SNAPSHOT_PARTS:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(self.dir, sid + part))
        return gone


@dataclass
class Pending:
    rid: str
    action: Action
    args: dict
    peer: Peer
    expires: float
    decision: asyncio.Future = field(repr=False)
    tier: str = CONFIRM
    authorizing: bool = False  # elevated: the password check is running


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
                 max_pending: int = MAX_PENDING, authorizer: Authorizer | None = None,
                 elevated_snapshotter: ElevatedSnapshotter | None = None,
                 recipe_host: recipes.Host | None = None, recipe_dir: str = recipes.RECIPE_DIR):
        self.audit = audit
        self.policy = policy
        self.runner = runner or Runner()
        self.snapshotter = snapshotter or Snapshotter()
        self.authorizer = authorizer or Authorizer()
        self.elevated_snapshotter = elevated_snapshotter or ElevatedSnapshotter()
        self.settings = settings or Settings(None)
        self.actions = {**ACTIONS, **self._internal_actions()} if actions is None else actions
        self.ttl = confirm_ttl
        self.max_pending = max_pending
        self.pending: dict[str, Pending] = {}
        self._change_lock = asyncio.Lock()
        self.clock = time.monotonic
        self.recipe_host = recipe_host or recipes.Host()
        self.recipe_dir = recipe_dir
        self._recipe_running = False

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
        auth: dict = {}
        if tier in NEEDS_APPROVAL:
            if len(self.pending) >= self.max_pending:
                return self._reject(rid, peer, name, "too many requests waiting for approval", clean)
            status, approver, auth = await self._await_approval(rid, peer, action, clean, tier, emit)
            if status != "approved":
                return {"status": status, "request": rid}
            approved_at = self.clock()
        try:
            return await self._execute(rid, peer, action, args, clean, tier, approver, approved_at,
                                       auth)
        except Exception as e:  # never leave a request without answer and final record
            print(f"broker: {action.name} {rid}: {e!r}", file=sys.stderr)
            self._log(rid, peer, action.name, "error", args=clean, tier=tier, approver=approver,
                      reason=type(e).__name__, **auth)
            return {"status": "error", "request": rid, "error": "internal error"}

    async def _await_approval(self, rid, peer, action, args, tier, emit) -> tuple[str, str | None, dict]:
        loop = asyncio.get_running_loop()
        p = Pending(rid, action, args, peer, time.time() + self.ttl, loop.create_future(), tier)
        self.pending[rid] = p
        try:
            self._log(rid, peer, action.name, "pending", args=args, tier=tier)
            if emit:
                await emit({"type": "event", "event": "pending", "request": rid,
                            "expires_in": int(self.ttl)})
            return await asyncio.wait_for(asyncio.shield(p.decision), self.ttl)
        except TimeoutError:
            self._log(rid, peer, action.name, "expired", args=args, tier=tier)
            return "expired", None, {}
        finally:
            self.pending.pop(rid, None)

    async def _execute(self, rid, peer, action, raw_args, args, tier, approver, approved_at,
                       auth=None) -> dict:
        auth = auth or {}
        lock = self._change_lock if tier != READ else contextlib.nullcontext()
        async with lock:
            if tier != READ:
                # The system may have changed while this waited for approval or for the lock:
                # an approval is only good for what the owner saw, and only for the TTL.
                if approved_at is not None and self.clock() - approved_at > self.ttl:
                    self._log(rid, peer, action.name, "expired", args=args, tier=tier,
                              approver=approver, reason="approval went stale while queued", **auth)
                    return {"status": "expired", "request": rid}
                try:
                    now_args, now_tier = await asyncio.to_thread(_check, action, raw_args)
                except ValidationError as e:
                    now_args, now_tier = None, str(e)
                if (now_args, now_tier) != (args, tier):
                    self._log(rid, peer, action.name, "rejected", args=args, tier=tier,
                              approver=approver, reason="system state changed, request again", **auth)
                    return {"status": "rejected", "request": rid,
                            "error": "system state changed, request again"}
            snap = None
            if tier == ELEVATED:
                try:
                    snap = await asyncio.to_thread(self.elevated_snapshotter.take, rid)
                except (SnapshotError, OSError) as e:
                    print(f"broker: snapshot for {rid} failed: {e}", file=sys.stderr)
                    self._log(rid, peer, action.name, "failed", args=args, tier=tier,
                              approver=approver, reason="snapshot failed", **auth)
                    return {"status": "failed", "request": rid, "error": "snapshot failed"}
            elif tier in (CHANGE, CONFIRM):
                snap = self.snapshotter.pre(f"tuxbutler: {action.name} {rid}")
            if tier != READ:
                self._log(rid, peer, action.name, "running", args=args, tier=tier,
                          approver=approver, snapshot=snap, **auth)
            t0 = time.monotonic()
            if tier == ELEVATED:
                res = await asyncio.to_thread(self._run_caged, rid, action, args)
            else:
                res = await asyncio.to_thread(execute, action, args, tier, self.runner)
        status = "ok" if res.exit == 0 else "failed"
        self._log(rid, peer, action.name, status, args=args, tier=tier, approver=approver,
                  snapshot=snap, exit=res.exit, duration_ms=int((time.monotonic() - t0) * 1000),
                  **auth)
        return {"status": status, "request": rid, "exit": res.exit, "output": res.output}

    def _run_caged(self, rid: str, action: Action, args: dict) -> ExecResult:
        r = self.runner.run(tuple(cage_argv(rid, args["command"])), action.timeout)
        text = scrub(r.output)
        if len(text) > MAX_OUTPUT:
            text = "[truncated]\n" + text[-MAX_OUTPUT:]
        return ExecResult(127 if r.exit is None else r.exit, text)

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
        out = []
        for p in self.pending.values():
            item = {"request": p.rid, "action": p.action.name, "args": p.args, "tier": p.tier,
                    "requested_by": self.policy.name_of(p.peer),
                    "expires_in": max(0, int(p.expires - now))}
            if p.tier == ELEVATED:
                item["reason"] = p.args.get("reason")
            out.append(item)
        return out

    def decide(self, peer: Peer, rid, approve: bool) -> dict:
        if not self.policy.may_approve(peer):
            return self._reject(rid if isinstance(rid, str) else _raw(rid), peer,
                                "approve" if approve else "deny", "approver not allowed")
        p = self.pending.get(rid) if isinstance(rid, str) else None
        if p is None or p.decision.done():
            return {"status": "unknown", "request": rid}
        if approve and p.tier == ELEVATED:
            # Never without the password: only decide_async runs the polkit check.
            return {"status": "error", "request": rid, "error": "needs the password check"}
        return self._settle(p, peer, "approved" if approve else "denied")

    async def decide_async(self, peer: Peer, rid, approve: bool, peer_start: int | None = None) -> dict:
        """approve.sock entry point. Approving an elevated request also needs the owner's
        password (polkit, off the event loop); denying stays one click."""
        p = self.pending.get(rid) if isinstance(rid, str) else None
        if not approve or p is None or p.tier != ELEVATED or not self.policy.may_approve(peer):
            return self.decide(peer, rid, approve)
        if p.decision.done():
            return {"status": "unknown", "request": rid}
        if peer_start is None:
            # Start time unknown at connect: polkit could not be pinned to this process.
            return {"status": "error", "request": rid, "error": "approver process unknown"}
        if p.authorizing:
            return {"status": "waiting", "request": rid, "error": "password check already running"}
        p.authorizing = True
        try:
            ok, detail = await asyncio.to_thread(self.authorizer.check, peer.pid, peer.uid, peer_start)
        finally:
            p.authorizing = False
        if self.pending.get(rid) is not p or p.decision.done():
            return {"status": "unknown", "request": rid}  # expired or denied meanwhile
        if not ok:
            res = self._settle(p, peer, "denied", reason="password not confirmed", polkit=detail)
            # The cause goes back too: "no dialog came" and "dialog closed" need different help.
            return {**res, "error": "password not confirmed", "polkit": detail}
        return self._settle(p, peer, "approved", polkit=detail)

    def _settle(self, p: Pending, peer: Peer, status: str, **extra) -> dict:
        who = self.policy.name_of(peer)
        self._log(p.rid, peer, p.action.name, status, args=p.args, tier=p.tier, approver=who, **extra)
        auth = {"polkit": extra["polkit"]} if "polkit" in extra else {}
        p.decision.set_result((status, who, auth))
        return {"status": status, "request": p.rid}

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

    # --- recipes (approve.sock only, docs/rezepte.md) -----------------------------------
    # The agent cannot reach approve.sock, so it can never start a recipe. One approval
    # covers exactly the plan the owner saw (plan hash); the password is asked once.

    def _recipe_plan(self, name, options) -> tuple[recipes.Recipe, dict]:
        r = recipes.load(name, self.recipe_dir)
        return r, recipes.plan(r, options, self.recipe_host)

    async def recipe_plan(self, peer: Peer, name, options) -> dict:
        if not self.policy.may_approve(peer):
            return self._reject(secrets.token_hex(6), peer, "recipe.plan", "approver not allowed")
        try:
            _r, plan = await asyncio.to_thread(self._recipe_plan, name, options)
        except recipes.RecipeError as e:
            return {"status": "rejected", "error": str(e)}
        return {"status": "ok", "plan": plan}

    async def recipe_run(self, peer: Peer, name, options, plan_hash, peer_start: int | None = None,
                         emit: Emit | None = None, gone=None) -> dict:
        """`gone()` is true once the owner's client has disconnected (Ctrl-C, window
        closed). The run then stops before the next step and ends as "aborted"; the step
        running at that moment finishes (never kill apt or dpkg halfway)."""
        rid = secrets.token_hex(6)
        if not self.policy.may_approve(peer):
            return self._reject(rid, peer, "recipe.run", "approver not allowed")
        if self._recipe_running:
            return {"status": "rejected", "request": rid, "error": "a recipe is running already"}
        self._recipe_running = True
        try:
            return await self._recipe_run(rid, peer, name, options, plan_hash, peer_start, emit, gone)
        except Exception as e:  # never leave the owner without answer and final record
            print(f"broker: recipe {rid}: {e!r}", file=sys.stderr)
            self._log(rid, peer, "recipe.run", "error", reason=type(e).__name__,
                      recipe=name if isinstance(name, str) else None)
            return {"status": "error", "request": rid, "error": "internal error"}
        finally:
            self._recipe_running = False

    async def _recipe_run(self, rid, peer, name, options, plan_hash, peer_start, emit, gone=None) -> dict:
        lost = []

        def detached() -> bool:
            return bool(lost) or (gone is not None and gone())

        async def say(ev: dict):
            # A client that went away must not turn the run into an "internal error":
            # remember it, the step loop stops before the next step.
            if emit and not detached():
                try:
                    await emit({"type": "event", "request": rid, **ev})
                except (ConnectionError, OSError):
                    lost.append(True)

        def refuse(reason: str, **extra) -> dict:
            self._log(rid, peer, "recipe.run", "rejected", reason=reason, **extra)
            return {"status": "rejected", "request": rid, "error": reason}

        try:
            recipe, plan = await asyncio.to_thread(self._recipe_plan, name, options)
        except recipes.RecipeError as e:
            return refuse(str(e), recipe=name if isinstance(name, str) else None)
        ids = {"recipe": recipe.name, "recipe_sha": recipe.sha256, "plan_hash": plan["plan_hash"]}
        if plan["plan_hash"] != plan_hash:
            return refuse("system changed, look again", **ids)
        if plan["blocked"]:
            return refuse("the plan has blocked steps", **ids)
        args = {"options": {k: o["value"] for k, o in plan["options"].items()}}
        if not plan["needs_password"]:
            self._log(rid, peer, "recipe.run", "ok", args=args, reason="nothing open", **ids)
            return {"status": "ok", "request": rid, "results": []}

        # Same second factor as an elevated approval: polkit, pinned to this process.
        if peer_start is None:
            return refuse("approver process unknown", **ids)
        who = self.policy.name_of(peer)
        self._log(rid, peer, "recipe.run", "pending", args=args, tier=ELEVATED, **ids)
        await say({"event": "recipe_auth"})
        ok, detail = await asyncio.to_thread(self.authorizer.check, peer.pid, peer.uid, peer_start)
        if not ok:
            self._log(rid, peer, "recipe.run", "denied", args=args, tier=ELEVATED, approver=who,
                      reason="password not confirmed", polkit=detail, **ids)
            return {"status": "denied", "request": rid, "error": "password not confirmed"}
        self._log(rid, peer, "recipe.run", "approved", args=args, tier=ELEVATED, approver=who,
                  polkit=detail, **ids)

        async with self._change_lock:
            # The password wait or the lock may have taken a while: the plan must still hold.
            try:
                recipe, now = await asyncio.to_thread(self._recipe_plan, name, options)
            except recipes.RecipeError as e:
                return refuse(str(e), **ids)
            if now["plan_hash"] != plan_hash:
                return refuse("system changed, look again", **ids)
            if detached():  # gone during the password prompt: nothing ran yet
                self._log(rid, peer, "recipe.run", ABORTED, args=args, tier=ELEVATED, approver=who,
                          reason=CLIENT_GONE, **ids)
                return {"status": ABORTED, "request": rid, "results": []}
            try:
                snap = await asyncio.to_thread(self.elevated_snapshotter.take, rid)
            except (SnapshotError, OSError) as e:
                print(f"broker: snapshot for recipe {rid} failed: {e}", file=sys.stderr)
                self._log(rid, peer, "recipe.run", "failed", reason="snapshot failed", **ids)
                return {"status": "failed", "request": rid, "error": "snapshot failed"}
            status, results = await self._recipe_steps(rid, peer, recipe, now, ids, who, snap, say,
                                                       detached)
        extra = {"reason": CLIENT_GONE} if status == ABORTED else {}
        self._log(rid, peer, "recipe.run", status, args=args, tier=ELEVATED, approver=who,
                  snapshot=snap, **extra, **ids)
        return {"status": status, "request": rid, "results": results}

    async def _recipe_steps(self, rid, peer, recipe, plan, ids, who, snap, say,
                            detached=lambda: False) -> tuple[str, list]:
        """Open root steps in recipe order, after one `apt-get update` if an apt package is
        open. A deviation stops the run; a failed step stops it unless the recipe says
        `bei_fehler = "weiter"` for that step. Replaced files are backed up per run.
        If the owner's client went away, the run stops before the next step ("aborted");
        the next run re-plans from the real system state and resumes there."""
        steps = {s["id"]: s for s in recipe.steps}
        ctx = recipes.new_context(rid)
        status, results = "ok", []
        if detached():
            return ABORTED, results
        if recipes.needs_refresh(recipe, plan):
            # Fresh package lists first: the plan showed packages the old lists did not know
            # as open. A failure is reported; the package steps then decide on their own.
            await say({"event": "recipe_step", "step": "paketlisten", "phase": "start"})
            t0 = time.monotonic()
            out = await asyncio.to_thread(recipes.refresh_lists, self.runner, ctx)
            st = "ok" if out.ok else "failed"
            self._log(rid, peer, "recipe.apt_update", st, args={"step": "paketlisten"},
                      tier=ELEVATED, approver=who,
                      snapshot=snap, duration_ms=int((time.monotonic() - t0) * 1000), **ids)
            res = {"step": "paketlisten", "status": st, "output": out.output}
            results.append(res)
            await say({"event": "recipe_step", "phase": "end", **res})
            if not out.ok:
                status = "failed"
        for entry in plan["steps"]:
            step = steps[entry["id"]]
            if entry["state"] == recipes.SKIPPED:
                continue
            if step["typ"] == "apt_quelle":
                ctx["source_ahead"] = True
            if entry["side"] != recipes.ROOT or entry["state"] != recipes.OPEN:
                continue
            if detached():
                return ABORTED, results
            action = f"recipe.{step['typ']}"
            log_args = recipes.audit_args(step)
            await say({"event": "recipe_step", "step": step["id"], "phase": "start"})
            self._log(rid, peer, action, "running", args=log_args, tier=ELEVATED, approver=who,
                      snapshot=snap, **ids)
            t0 = time.monotonic()
            try:
                out = await asyncio.to_thread(recipes.run_step, step, self.recipe_host,
                                              self.runner, recipe, ctx)
            except (recipes.RecipeError, OSError) as e:
                reason = str(e) if isinstance(e, recipes.RecipeError) else f"{type(e).__name__}: {e.strerror}"
                backups = list(ctx["backups"])
                self._log(rid, peer, action, "rejected", args=log_args, tier=ELEVATED,
                          approver=who, reason=reason, **({"backups": backups} if backups else {}),
                          **ids)
                res = {"step": step["id"], "status": "stopped", "output": reason}
                if backups:
                    res["backups"] = backups
                results.append(res)
                await say({"event": "recipe_step", "phase": "end", **res})
                return "stopped", results
            st = "ok" if out.ok else "failed"
            self._log(rid, peer, action, st, args=log_args, tier=ELEVATED, approver=who,
                      duration_ms=int((time.monotonic() - t0) * 1000),
                      **({"backups": out.backups} if out.backups else {}), **ids)
            res = {"step": step["id"], "status": st, "output": out.output}
            if out.handoff:
                res["handoff"] = out.handoff
            if out.backups:
                res["backups"] = out.backups
            results.append(res)
            await say({"event": "recipe_step", "phase": "end", **res})
            if not out.ok:
                if step.get("bei_fehler") != recipes.CONTINUE:
                    return "stopped", results
                status = "failed"
        return status, results
