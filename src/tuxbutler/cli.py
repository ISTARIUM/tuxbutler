"""tuxbutler: owner CLI. Chat over chat.sock; approvals and audit log over approve.sock."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .brokerd import RUNDIR
from .client import Client, access_hint
from .display import butler_summary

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
        line = f"{r.get('ts', '')[:19]}  {r.get('status', ''):7} {what:22} {butler_summary(r)}"
        if r.get("error"):
            line += f"  ({r['error']})"
        print(line)
    return 0


# --- recipes (docs/rezepte.md). Recipes are German, so their output is German too. -------

_STATE_DE = {"done": "erledigt", "open": "offen", "skipped": "entfällt", "blocked": "BLOCKIERT",
             "info": "info", "owner": "du"}
_YES = ("y", "yes", "j", "ja")
# What Ctrl-C left behind, by where `tuxbutler rezept` was.
_ABORT = {
    "plan": "Abgebrochen. Nichts geändert.",
    "run": "Abgebrochen. Ein schon laufender Schritt wird noch fertig, danach hält das Rezept "
           "an. Nochmal starten setzt dort fort.",
    "owner": "Abgebrochen. Die übrigen Fragen entfallen; nochmal starten stellt sie erneut.",
}


def _indent(text: str, prefix: str = "      | ") -> str:
    return "\n".join(prefix + line for line in text.rstrip("\n").split("\n"))


def _effect_lines(s: dict) -> list[str]:
    e = s.get("effect") or {}
    t = s["typ"]
    if t == "paket":
        return [f"      {e['source']}: {e['name']} ({e['from']})"]
    if t == "apt_quelle":
        lines = [f"      Schlüssel: {e['key_url']}",
                 f"      Fingerabdruck: {e['fingerprint']}",
                 f"      Schlüsselbund: {e['keyring']}",
                 f"      Quelle {e['sources_file']}:", _indent(e["content"]),
                 f"      Vorrang {e['pref_file']}:", _indent(e["pref_content"])]
        lines += [f"      entfernt {p} (alte Form derselben Quelle)" for p in e.get("removes", [])]
        return lines
    if t == "flatpak_quelle":
        return [f"      Flatpak-Quelle {e['remote']} (systemweit): {e['repo_url']}",
                f"      Schlüssel aus: {e['repo_file_url']}",
                f"      Fingerabdruck: {e['fingerprint']}"]
    if t == "datei":
        return [f"      Datei {e['path']} (Rechte {e['mode']}, Eigentümer root), Inhalt:",
                _indent(e["content"])]
    if t == "modul":
        check = f", danach prüfen: {e['check_path']}" if e.get("check_path") else ""
        return [f"      modprobe {e['module']}{check}"]
    if t == "nutzer":
        return [f"      in deinem Konto, als du: {e['app']} in den Autostart (fragt vorher)"]
    return []


def _owner_request(butler, s: dict):
    from .recipes import OWNER_ACTIONS
    action = OWNER_ACTIONS[s["effect"].get("action", "autostart")]
    return butler.classify(action, {"app": s["effect"]["app"]})


def _owner_question(butler, req) -> str:
    """The question for an owner step, in German like the rest of the recipe output (the
    butler's own summary is English: it is what the chat and the app show)."""
    name = butler.app_name(req.args["app"])
    if req.plan.get("mode") == "unhide":
        return f"{name} beim Anmelden wieder starten (TuxButlers Abschalt-Eintrag entfernen)"
    return f"{name} beim Anmelden starten ({req.args['app']} in den Autostart-Ordner kopieren)"


def _owner_state(butler, s: dict) -> tuple[bool, str]:
    """(can run, text) for an owner step, decided by the butler's own checks."""
    from .butler import Rejected
    try:
        req = _owner_request(butler, s)
        return True, _owner_question(butler, req)
    except Rejected as e:
        return False, str(e)


def _print_plan(p: dict, butler) -> None:
    print(f"Rezept: {p['title']} ({p['name']})")
    if p["description"]:
        print(p["description"])
    if p["options"]:
        print("\nOptionen (ändern mit --option name=wert):")
        for k, o in p["options"].items():
            print(f"  {k} = {o['value']}   ({o['frage']}; möglich: {', '.join(o['werte'])})")
    inv = p.get("inventory")
    if inv:
        print("\nBestandsaufnahme:")
        for line in inv["lines"]:
            print(f"  {line}")
        print(f"  Sitzung: {os.environ.get('XDG_SESSION_TYPE') or 'unbekannt'}")
        for w in inv["warnings"]:
            print(f"  Achtung: {w}")
    print("\nSchritte:")
    n = 0
    for s in p["steps"]:
        if s["typ"] in ("pruefen", "hinweis"):
            continue
        n += 1
        state = s["state"]
        print(f"  {n:2}. [{_STATE_DE.get(state, state)}] {s['titel']}")
        if state == "skipped":
            continue
        if state == "owner":
            ok, text = _owner_state(butler, s)
            print("      fragt dich nach dem Lauf" if ok else
                  f"      jetzt nicht möglich ({text}); nach dem Lauf wird nochmal geprüft")
            continue
        if s.get("note"):
            print(f"      Hinweis: {s['note']}")
        if state in ("open", "blocked"):
            for line in _effect_lines(s):
                print(line)


def _print_event(ev: dict, handoffs: list | None = None) -> None:
    if ev.get("event") == "recipe_auth":
        print("Das System fragt jetzt nach deinem Passwort ...")
    elif ev.get("event") == "recipe_step":
        if ev.get("phase") == "start":
            print(f"> {ev['step']} ...", flush=True)
        else:
            label = {"ok": "fertig", "failed": "FEHLGESCHLAGEN", "stopped": "ANGEHALTEN"}
            print(f"  {ev['step']}: {label.get(ev.get('status'), ev.get('status'))}")
            if ev.get("status") != "ok" and ev.get("output"):
                print(_indent(ev["output"][-1500:], "    "))
            for b in ev.get("backups") or ():
                print(f"    alte Fassung gesichert: {b}")
            if ev.get("handoff"):
                print("\n  Das machst du selbst:\n" + _indent(ev["handoff"], "    ") + "\n")
                if handoffs is not None:
                    handoffs.append(ev["handoff"])


def _owner_steps(butler, p: dict) -> bool:
    """False if a step the owner said yes to did not go through."""
    from .butler import Rejected
    all_ok = True
    for s in p["steps"]:
        if s["state"] != "owner":
            continue
        ok, text = _owner_state(butler, s)
        if not ok:
            print(f"{s['titel']}: entfällt ({text})")
            continue
        if input(f"{text}? [j/N] ").strip().lower() not in _YES:
            print("Nicht gemacht.")
            continue
        try:
            res = butler.run(_owner_request(butler, s))
        except Rejected as e:
            res = {"status": "rejected", "error": str(e)}
        print("Erledigt." if res.get("status") == "ok" and not res.get("note")
              else res.get("output") if res.get("status") == "ok" else f"Fehler: {res.get('error')}")
        all_ok = all_ok and res.get("status") == "ok"
    return all_ok


def _hints(p: dict, new: set[str] | None) -> list[str]:
    """Hint texts for the end of a run. A hint with `nur_wenn_neu` only shows if one of
    its steps installed something in this run (`new`: ids of steps that ran ok); None
    (dry run) shows every hint."""
    out = []
    for s in p["steps"]:
        if s["typ"] != "hinweis" or s["state"] == "skipped":
            continue
        cond = s.get("nur_wenn_neu")
        if cond and new is not None and not new & set(cond):
            continue
        out.append(s.get("text", ""))
    # Plans of an older broker carry only the texts.
    return out if any(s["typ"] == "hinweis" and "text" in s for s in p["steps"]) else list(p["hints"])


def _recipe_failed(res: dict) -> bool:
    if res.get("type") == "error" or res.get("status") not in ("ok", None):
        print(f"Fehler: {res.get('error') or res.get('status')}", file=sys.stderr)
        return True
    return False


def cmd_recipe(a) -> int:
    """`tuxbutler rezept`. Ctrl-C ends it with a short line and exit 130, no traceback.
    During a run the broker sees the connection close, lets the running step finish and
    stops before the next one; running the recipe again resumes there."""
    state = {"phase": "plan"}
    try:
        return _cmd_recipe(a, state)
    except KeyboardInterrupt:
        print("\n" + _ABORT[state["phase"]], file=sys.stderr)
        return 130


def _cmd_recipe(a, state: dict) -> int:
    from . import recipes
    if a.name is None:
        items = recipes.available()
        if not items:
            print("Keine Rezepte installiert.")
        for name, title in items:
            print(f"{name:24} {title}")
        return 0
    options = {}
    for item in a.option or []:
        key, sep, val = item.partition("=")
        if not sep:
            print(f"--option erwartet name=wert, nicht: {item}", file=sys.stderr)
            return 2
        options[key.strip()] = val.strip()
    from .butler import Butler
    butler = Butler()
    with _connect(a.socket) as c:
        res = c.request("recipe_plan", name=a.name, options=options)
        if _recipe_failed(res):
            return 1
        p = res["plan"]
        _print_plan(p, butler)
        if a.trockenlauf:
            hints = _hints(p, None)
            if hints:
                print("\nAm Ende bekommst du diese Hinweise:")
            for h in hints:
                print(_indent(h, "  "))
            if p["blocked"]:
                print("\nBlockierte Schritte: das Rezept würde so nicht laufen. "
                      "Trockenlauf: nichts geändert.")
                return 1
            print("\nTrockenlauf: nichts geändert.")
            return 0
        if p["blocked"]:
            print("\nBlockierte Schritte: das Rezept läuft so nicht. Nichts geändert.")
            return 1
        status, results, handoffs = "ok", [], []
        if p["needs_password"]:
            q = "\nDiese Schritte ausführen? Danach fragt das System einmal nach deinem Passwort. [j/N] "
            if input(q).strip().lower() not in _YES:
                print("Nicht ausgeführt.")
                return 1
            state["phase"] = "run"
            res = c.request("recipe_run", on_event=lambda ev: _print_event(ev, handoffs),
                            name=a.name, options=options, plan_hash=p["plan_hash"])
            status, results = res.get("status"), res.get("results") or []
            if status not in ("ok", "failed"):
                print(f"Nicht ausgeführt: {res.get('error') or status}" if status != "stopped"
                      else "Angehalten: die übrigen Schritte laufen nicht. Nochmal starten "
                           "setzt beim offenen Schritt fort.")
                _print_handoffs(handoffs)
                return 1
        else:
            print("\nAlle Schritte mit Systemrechten sind schon erledigt.")
    state["phase"] = "owner"
    owner_ok = _owner_steps(butler, p)
    # Hints such as "log out once" only after a fresh install in this run, not on reruns.
    hints = _hints(p, {r.get("step") for r in results if r.get("status") == "ok"})
    if hints:
        print()
        for h in hints:
            print(h)
    # What only the owner can do (e.g. enroll the MOK key) scrolled away above: once more.
    _print_handoffs(handoffs)
    if status == "failed" or not owner_ok:
        print("\nNicht alles hat geklappt (siehe oben). Nochmal starten setzt dort fort.")
        return 1
    print("\nAlles erledigt.")
    return 0


def _print_handoffs(handoffs: list) -> None:
    if handoffs:
        print("\nNoch offen, das machst du selbst:")
        for h in handoffs:
            print(_indent(h, "  "))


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
    p = sub.add_parser("rezept", help="list the shipped recipes, or run one (asks once)")
    p.add_argument("name", nargs="?")
    p.add_argument("--option", action="append", metavar="NAME=WERT",
                   help="choose one of the recipe's listed values")
    p.add_argument("--trockenlauf", action="store_true",
                   help="only show the plan and the checks; change nothing")
    a = ap.parse_args(argv)
    if a.cmd == "rezept":
        return cmd_recipe(a)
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
