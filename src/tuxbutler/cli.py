"""tuxbutler: owner CLI. Chat over chat.sock; approvals and audit log over approve.sock."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .brokerd import RUNDIR
from .client import Client, access_hint

APPROVE_SOCK = f"{RUNDIR}/approve.sock"


def _connect(path: str) -> Client:
    try:
        return Client(path)
    except PermissionError:
        sys.exit("No access: " + access_hint())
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


def cmd_undo(b, a) -> int:
    r = b.last_change()
    if r is None:
        print("Nothing to undo.")
        return 1
    answer = input(f"Undo: {r.get('summary')}? [y/N] ").strip().lower()
    if answer not in ("y", "yes", "j", "ja"):
        print("Not undone.")
        return 1
    res = b.undo_last()
    print(res.get("output") or f"Error: {res.get('error')}")
    return 0 if res.get("status") == "ok" else 1


def cmd_butler_log(b, a) -> int:
    records = b.history(a.n)
    if not records:
        print("No butler changes yet.")
    for r in records:
        if a.json:
            print(json.dumps(r, ensure_ascii=False))
            continue
        what = "undo" if r.get("action") == "undo" else r.get("action", "")
        line = f"{r.get('ts', '')[:19]}  {r.get('status', ''):7} {what:22} {r.get('summary') or ''}"
        if r.get("error"):
            line += f"  ({r['error']})"
        print(line)
    return 0


def _is_root() -> bool:
    return os.geteuid() == 0


def cmd_update(a) -> int:
    """Root side of the self-update (spec §12.1); `--check` works for everyone."""
    from . import updater
    if not a.check and not _is_root():
        print("Run as root: sudo tuxbutler update", file=sys.stderr)
        return 1
    u = updater.Updater()
    if a.check:
        try:
            info = u.check()
        except updater.UpdateError as e:
            print(f"installed: {updater.__version__}\ncheck failed: {e}")
            return 1
        print(f"installed: {info['installed']}")
        print(f"latest: {info['latest']}")
        print(f"update available: {'yes' if info['update_available'] else 'no'}")
        print(f"automatic updates: {'on' if info['autoupdate'] else 'off'}")
        if not info["release_key"]:
            print(f"cannot update: {info['key_problem']}")
        return 0
    # Unattended (timer, or the unit the agent's approved request starts): no security
    # check after the install counts as a failure. At a terminal it is only a warning.
    strict = a.auto or not sys.stdin.isatty()
    o = u.run(auto=a.auto, strict=strict)
    if o.result == "off":
        return 0
    if o.result == "up_to_date":
        print(f"tuxbutler {o.old} is up to date ({o.reason}).")
        return 0
    if o.result == "updated":
        print(f"tuxbutler updated from {o.old} to {o.new}. Restart tuxbutler chat / the app.")
        return 0
    label = {"rolled_back": "rolled back", "refused": "not updated"}.get(o.result, o.result)
    print(f"Update {label}: {o.reason}", file=sys.stderr)
    return 1


def cmd_autoupdate(a) -> int:
    from . import updater
    if a.state == "status":
        print(f"Automatic updates: {'on' if updater.autoupdate_enabled() else 'off'}")
        if not updater.signer_lines():
            print("No release key installed yet: updates are refused until releases are signed.")
        return 0
    if not _is_root():
        print(f"Run as root: sudo tuxbutler autoupdate {a.state}", file=sys.stderr)
        return 1
    updater.set_autoupdate(a.state == "on")
    print(f"Automatic updates: {a.state} (daily, latest signed release only).")
    if a.state == "on" and not updater.signer_lines():
        print("Note: no release key installed yet, so every update is refused until releases are signed.")
    return 0


def main(argv=None) -> int:
    from . import __version__
    ap = argparse.ArgumentParser(prog="tuxbutler")
    ap.add_argument("--version", action="version", version=f"tuxbutler {__version__}")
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
    sub.add_parser("app", help="open the desktop window (chat, approvals, logs)")
    sub.add_parser("undo", help="undo the last change tuxbutler made in your account")
    p = sub.add_parser("butler-log", help="recent changes tuxbutler made in your account")
    p.add_argument("n", nargs="?", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("update", help="install the latest signed release (root)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="only show installed and latest version")
    mode.add_argument("--auto", action="store_true",
                      help="timer mode: does nothing unless 'tuxbutler autoupdate on'")
    p = sub.add_parser("autoupdate", help="daily automatic updates: on, off or status")
    p.add_argument("state", nargs="?", choices=("on", "off", "status"), default="status")
    a = ap.parse_args(argv)
    if a.cmd == "update":
        return cmd_update(a)
    if a.cmd == "autoupdate":
        return cmd_autoupdate(a)
    if a.cmd == "chat":
        from .chat import run
        return run(new=a.new)
    if a.cmd == "app":
        try:  # GTK only here: the rest of the CLI stays stdlib
            from .app import main as app_main
        except (ImportError, ValueError) as e:
            sys.exit(f"The desktop app needs python3-gi, gir1.2-gtk-4.0 and gir1.2-adw-1 ({e}). "
                     f"Use: tuxbutler chat")
        return app_main()
    if a.cmd in ("undo", "butler-log"):
        # Owner side only: the butler log lives in your own account, no socket involved.
        from .butler import Butler
        return (cmd_undo if a.cmd == "undo" else cmd_butler_log)(Butler(), a)
    handler = {"pending": cmd_pending, "approve": cmd_decide, "deny": cmd_decide, "log": cmd_log,
               "retention": cmd_retention}
    with _connect(a.socket) as c:
        return handler[a.cmd](c, a)
