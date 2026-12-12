"""tuxbutler: owner CLI. Chat over chat.sock; approvals and audit log over approve.sock."""

from __future__ import annotations

import argparse
import json
import sys

from .brokerd import RUNDIR
from .client import Client

APPROVE_SOCK = f"{RUNDIR}/approve.sock"


def _connect(path: str) -> Client:
    try:
        return Client(path)
    except PermissionError:
        sys.exit("No access to the broker: your account is not in the group tuxbutler-users.")
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit("The broker is not running.")


def _fmt_args(args: dict) -> str:
    return " ".join(f"{k}={v}" for k, v in args.items() if v is not None)


def cmd_pending(c: Client, a) -> int:
    res = c.request("pending")
    if _failed(res):
        return 1
    items = res.get("pending", [])
    if not items:
        print("Nothing waiting for approval.")
    for p in items:
        print(f"{p['request']}  {p['action']} {_fmt_args(p['args'])}  "
              f"(by {p['requested_by']}, {p['expires_in'] // 60} min left)")
    return 0


def cmd_decide(c: Client, a) -> int:
    approve = a.cmd == "approve"
    if approve and not a.yes:
        match = [p for p in c.request("pending").get("pending", []) if p["request"] == a.request]
        if not match:
            print("No such request waiting.")
            return 1
        p = match[0]
        answer = input(f"Allow {p['action']} {_fmt_args(p['args'])}? [y/N] ").strip().lower()
        if answer not in ("y", "yes", "j", "ja"):
            print("Not approved.")
            return 1
    res = c.request(a.cmd, request=a.request)
    print(res.get("status", res.get("error")))
    return 0 if res.get("status") in ("approved", "denied") else 1


def _failed(res: dict) -> bool:
    if res.get("type") == "error" or res.get("status") not in ("ok", None):
        print(f"Error: {res.get('error') or res.get('status')}", file=sys.stderr)
        return True
    return False


def cmd_log(c: Client, a) -> int:
    res = c.request("audit_tail", n=a.n)
    if _failed(res):
        return 1
    for r in res.get("records", []):
        print(json.dumps(r, ensure_ascii=False) if a.json else
              f"{r.get('ts', '')[:19]}  {r.get('status', ''):9} {r.get('action', '')} "
              f"{_fmt_args(r['args']) if isinstance(r.get('args'), dict) else ''}")
    return 0


def cmd_retention(c: Client, a) -> int:
    if a.days is None:
        res = c.request("retention")
        if _failed(res):
            return 1
        print(f"Audit log is kept for {res['days']} days.")
        return 0
    res = c.request("retention_set", days=a.days)
    if _failed(res):
        return 1
    print(res["output"])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tuxbutler")
    ap.add_argument("--socket", default=APPROVE_SOCK, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pending", help="actions waiting for your approval")
    for name in ("approve", "deny"):
        p = sub.add_parser(name, help=f"{name} a waiting action")
        p.add_argument("request")
        if name == "approve":
            p.add_argument("-y", "--yes", action="store_true", help="do not ask again")
    p = sub.add_parser("log", help="recent broker actions")
    p.add_argument("n", nargs="?", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("retention", help="show or set how many days the audit log is kept")
    p.add_argument("days", nargs="?", type=int)
    p = sub.add_parser("chat", help="chat with the agent in this terminal")
    p.add_argument("--new", action="store_true", help="start a new conversation")
    a = ap.parse_args(argv)
    if a.cmd == "chat":
        from .chat import run
        return run(new=a.new)
    handler = {"pending": cmd_pending, "approve": cmd_decide, "deny": cmd_decide, "log": cmd_log,
               "retention": cmd_retention}
    with _connect(a.socket) as c:
        return handler[a.cmd](c, a)
