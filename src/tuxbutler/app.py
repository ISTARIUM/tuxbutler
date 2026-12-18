"""`tuxbutler-app`: the desktop window for the chat (concept-butler §5).

GTK 4 + libadwaita via python3-gi: the only module that imports gi (owner, 2026-12-12).
All logic lives in `session.Session`; this file only draws it. Socket I/O and butler runs
happen in worker threads, results come back through GLib.idle_add: the main loop never
blocks. Approval cards never decide by themselves, and the keyboard focus stays in the
message field, so Enter cannot approve anything.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from concurrent.futures import Future

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from . import __version__  # noqa: E402
from .display import (STATS_EVERY, STATS_SECONDS, audit_line, butler_line, check_link,  # noqa: E402
                      HISTORY_KEEP, SEND_CTRL_ENTER, SEND_ENTER, append_history, clear_history,
                      font_css, link_markup, load_font_scale, load_history, load_send_key,
                      next_font_scale, plain_text, reveal, rss_bytes, save_font_scale, save_send_key,
                      send_hint, sends_on_enter, stats_enabled, stats_line, strip_controls,
                      trim_history)
from .session import (APPROVE_SOCK, CHAT_SOCK, EXIT_WORDS, UI, Prompt, Session, Unavailable,  # noqa: E402
                      card_failed, set_result, should_notify)

APP_ID = "eu.istarium.tuxbutler"
POLL_SECONDS = 10  # approve.sock while idle: requests from elsewhere (CLI, a cancelled turn)
XORG_HINT = ("You are in an Xorg session: other programs could click Allow. "
             "Wayland is safer.")
ELEVATED_WARNING = "Runs as administrator. Your password will be asked next."
ALLOW_DELAY_MS = 700  # a click meant for something else must not land on a fresh Allow

CSS = """
.tb-user { background-color: alpha(@accent_bg_color, 0.18); border-radius: 12px;
           padding: 8px 12px; }
.tb-card { padding: 12px; }
.tb-mono { font-family: monospace; }
"""


def _idle(fn, *args) -> None:
    """Run fn(*args) once on the GTK main loop (from any thread)."""
    def once():
        fn(*args)
        return GLib.SOURCE_REMOVE
    GLib.idle_add(once)


def _background(fn, *args) -> None:
    threading.Thread(target=fn, args=args, daemon=True).start()


def _label(text: str = "", *classes: str, markup: bool = False, selectable: bool = True) -> Gtk.Label:
    lab = Gtk.Label(xalign=0, wrap=True, selectable=selectable)
    lab.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if markup:
        lab.set_markup(text)
    else:
        lab.set_text(text)
    for c in classes:
        lab.add_css_class(c)
    return lab


def _mono_view(text: str, max_height: int | None = 240) -> Gtk.ScrolledWindow:
    """Wrapped, so nothing hides past the right edge. max_height None: always all of it."""
    view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                        wrap_mode=Gtk.WrapMode.WORD_CHAR, top_margin=6, bottom_margin=6,
                        left_margin=8, right_margin=8)
    view.get_buffer().set_text(text.rstrip("\n"))
    sw = Gtk.ScrolledWindow(propagate_natural_height=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
    if max_height is None:
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.NEVER)
    else:
        sw.set_max_content_height(max_height)
    sw.set_child(view)
    sw.add_css_class("card")
    return sw


def _state_file(name: str) -> str:
    base = os.environ.get("XDG_STATE_HOME", "")
    base = base if base.startswith("/") else os.path.expanduser("~/.local/state")
    return os.path.join(base, "tuxbutler", name)


class Bridge(UI):
    """Session callbacks (worker threads) hopped onto the main loop."""

    def __init__(self, win: "Window"):
        self.win = win

    def text(self, text):
        _idle(self.win.add_agent_text, strip_controls(text))

    def tool(self, line):
        _idle(self.win.add_tool, f"· {strip_controls(line)}")

    def error(self, text):
        _idle(self.win.add_error, strip_controls(text))

    def note(self, text):
        _idle(self.win.add_dim, f"· {strip_controls(text)}")

    def ask(self, prompt: Prompt) -> Future:
        fut: Future = Future()
        _idle(self.win.add_card, prompt, fut)
        return fut

    def decided(self, prompt, result, warning=""):
        _idle(self.win.card_decided, prompt, result, warning)

    def turn_done(self, status, detail=""):
        _idle(self.win.on_turn_done, status, detail)


class Card(Gtk.Box):
    """One approval question inside the chat."""

    def __init__(self, prompt: Prompt, fut: Future):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.prompt, self.fut = prompt, fut
        self.add_css_class("card")
        self.add_css_class("tb-card")
        elevated = prompt.kind == "elevated"
        if prompt.kind == "butler":
            heading = "Approval needed (your account)"
        elif elevated:
            heading = "Administrator command requested"
        else:
            heading = "Approval needed"
        self.append(_label(heading, "heading"))
        # When it appeared: next to "pending" in the log, slow agent vs. unseen question.
        self.append(_label(f"asked at {time.strftime('%H:%M:%S')}", "dim-label", "caption"))
        if elevated:
            # Verbatim, wrapped and never cut short.
            n = prompt.command.count("\n") + 1
            self.append(_label("Runs as root, in a cage without access to homes, disks, firmware. "
                               "The command exactly as it will run:", "dim-label"))
            self.append(_label(f"{n} line{'s' if n != 1 else ''}", "dim-label", "caption"))
            # Tabs, zero-width and bidi characters show as marks (reveal): nothing hides.
            self.append(_mono_view(reveal(prompt.command), None))
            self.append(_label(f"Reason: {reveal(prompt.reason)}"))
            self.append(_label(ELEVATED_WARNING, "error"))
        else:
            self.append(_label(reveal(prompt.title)))
            if prompt.args:
                self.append(_label(reveal(prompt.args), "dim-label", "tb-mono"))
            if prompt.diff:
                self.append(_mono_view(reveal(prompt.diff)))
        self.result = _label("", "dim-label")
        self.result.set_visible(False)
        self.append(self.result)
        self.buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        deny = Gtk.Button(label="Deny")
        allow = Gtk.Button(label="Allow")
        allow.add_css_class("destructive-action" if elevated else "suggested-action")
        # Never the default widget, never auto-focused: Enter must not approve.
        allow.set_receives_default(False)
        # Not clickable until the card has been on screen for a moment.
        allow.set_sensitive(False)
        self.allow, self._armed = allow, False
        self.connect("map", lambda *_: self._arm())
        deny.connect("clicked", lambda *_: self.answer(False))
        allow.connect("clicked", lambda *_: self.answer(True))
        self.buttons.append(deny)
        self.buttons.append(allow)
        self.append(self.buttons)

    def _arm(self) -> None:
        if self._armed:
            return
        self._armed = True

        def enable():
            self.allow.set_sensitive(True)
            return GLib.SOURCE_REMOVE
        GLib.timeout_add(ALLOW_DELAY_MS, enable)

    def answer(self, ok: bool) -> None:
        self.buttons.set_visible(False)
        if not set_result(self.fut, ok):
            self.show_result("This request is no longer open.")
            return
        if ok and self.prompt.kind == "elevated":
            self.show_result("Waiting for your password …")
        elif ok:
            self.show_result("Allowed, running …")
        else:
            self.show_result("Denying …")

    def show_result(self, text: str, warning: str = "") -> None:
        self.buttons.set_visible(False)
        self.result.set_text(text + (f"\n{warning}" if warning else ""))
        if warning:
            self.result.remove_css_class("dim-label")
            self.result.add_css_class("error")
        self.result.set_visible(True)


class Window(Adw.ApplicationWindow):
    def __init__(self, app: "App"):
        super().__init__(application=app, title="tuxbutler", default_width=760, default_height=820)
        self.app = app
        self.busy = False
        self.session = Session(Bridge(self), app.chat_path, app.approve_path)

        self.toasts = Adw.ToastOverlay()
        view = Adw.ToolbarView()
        self.toasts.set_child(view)
        self.set_content(self.toasts)

        header = Adw.HeaderBar()
        self.heading = Adw.WindowTitle(title="tuxbutler", subtitle="connecting …")
        header.set_title_widget(self.heading)
        self.new_btn = Gtk.Button(icon_name="document-new-symbolic", tooltip_text="New conversation")
        self.new_btn.connect("clicked", lambda *_: self.new_conversation())
        undo = Gtk.Button(icon_name="edit-undo-symbolic", tooltip_text="Undo last change")
        undo.connect("clicked", lambda *_: self.undo_last())
        header.pack_start(self.new_btn)
        header.pack_start(undo)
        menu = Gio.Menu()
        menu.append("Change log", "win.changelog")
        menu.append("My account changes", "win.butlerlog")
        text_size = Gio.Menu()
        text_size.append("Larger text", "win.zoom-in")
        text_size.append("Smaller text", "win.zoom-out")
        text_size.append("Normal text size", "win.zoom-reset")
        menu.append_section(None, text_size)
        keys_menu = Gio.Menu()
        keys_menu.append("Ctrl+Enter sends", "win.ctrl-enter-sends")
        menu.append_section(None, keys_menu)
        menu.append("About tuxbutler", "app.about")
        header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu,
                                       tooltip_text="Menu"))
        view.add_top_bar(header)
        for name, fn in (("changelog", self.show_changelog), ("butlerlog", self.show_butler_log),
                         ("zoom-in", lambda: self.change_font(1)),
                         ("zoom-out", lambda: self.change_font(-1)),
                         ("zoom-reset", lambda: self.change_font(0))):
            act = Gio.SimpleAction.new(name, None)
            act.connect("activate", lambda *_, f=fn: f())
            self.add_action(act)
        # Send key: Enter (default) or Ctrl+Enter, from the same app.json.
        self.send_key = load_send_key()
        act = Gio.SimpleAction.new_stateful("ctrl-enter-sends", None,
                                            GLib.Variant.new_boolean(self.send_key == SEND_CTRL_ENTER))
        act.connect("change-state", self._on_send_key)
        self.add_action(act)
        # Text size: the owner's choice from ~/.config/tuxbutler/app.json, all of the window.
        self.add_css_class("tb-window")
        self.font_scale = load_font_scale()
        self.font_css = Gtk.CssProvider()
        self.font_css.load_from_string(font_css(self.font_scale))
        Gtk.StyleContext.add_provider_for_display(self.get_display(), self.font_css,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1)
        # Measurement hook (TUXBUTLER_APP_STATS=1): nothing at all is counted otherwise.
        self._stats = {"messages": 0, "t0": None, "last_ms": None} if stats_enabled() else None

        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.status_banner = Adw.Banner()
        body.append(self.status_banner)
        self.xorg_banner = Adw.Banner(title=XORG_HINT, button_label="Dismiss")
        self.xorg_banner.connect("button-clicked", lambda *_: self.dismiss_xorg_hint())
        body.append(self.xorg_banner)
        if os.environ.get("XDG_SESSION_TYPE") == "x11" and not os.path.exists(_state_file("xorg-hint-dismissed")):
            self.xorg_banner.set_revealed(True)

        self.scroller = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10,
                            margin_top=12, margin_bottom=12, margin_start=12, margin_end=12)
        clamp = Adw.Clamp(maximum_size=760, tightening_threshold=600)
        clamp.set_child(self.list)
        self.scroller.set_child(clamp)
        # Follow new output while the owner is at the bottom; stay put while they read above.
        self._stick = True
        self._bottom_queued = False
        adj = self.scroller.get_vadjustment()
        adj.connect("changed", self._keep_bottom)
        adj.connect("value-changed", self._track_bottom)
        body.append(self.scroller)
        view.set_content(body)

        bottom = Gtk.Box(spacing=8, margin_top=6, margin_bottom=8, margin_start=12, margin_end=12)
        self.input = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, hexpand=True, accepts_tab=False,
                                  top_margin=8, bottom_margin=8, left_margin=10, right_margin=10)
        # Capture phase: the text view's own key handling would insert the newline first.
        keys = Gtk.EventControllerKey(propagation_phase=Gtk.PropagationPhase.CAPTURE)
        keys.connect("key-pressed", self._on_key)
        self.input.add_controller(keys)
        box = Gtk.ScrolledWindow(propagate_natural_height=True, max_content_height=160,
                                 hscrollbar_policy=Gtk.PolicyType.NEVER, hexpand=True)
        box.set_child(self.input)
        box.add_css_class("card")
        self.send_btn = Gtk.Button(icon_name="go-up-symbolic", valign=Gtk.Align.END)
        self.send_btn.add_css_class("suggested-action")
        self.send_btn.add_css_class("circular")
        self.send_btn.connect("clicked", lambda *_: self.send())
        self.stop_btn = Gtk.Button(label="Stop", tooltip_text="Stop the agent", valign=Gtk.Align.END,
                                   visible=False)
        self.stop_btn.add_css_class("destructive-action")
        self.stop_btn.connect("clicked", lambda *_: self.stop())
        bottom.append(box)
        bottom.append(self.send_btn)
        bottom.append(self.stop_btn)
        view.add_bottom_bar(bottom)

        self.connect("close-request", self._on_close)
        self._history_ok = True
        self._restore_history()
        self.hint = None
        self._show_send_key()
        _background(self.session.announce_update)
        self.set_focus(self.input)
        self.refresh_status()
        self._poll_id = GLib.timeout_add_seconds(POLL_SECONDS, self._poll)
        self._stats_id = (GLib.timeout_add_seconds(STATS_SECONDS, self._stats_tick)
                          if self._stats is not None else None)
        _background(self.session.approvals.check)

    # --- chat list --------------------------------------------------------------------
    def _keep_bottom(self, adj):
        # "changed" fires mid-allocation: a set_value there is ignored until the next
        # re-layout (new rows stayed hidden below). Scroll once allocation is done.
        if self._stick and not self._bottom_queued:
            self._bottom_queued = True
            GLib.idle_add(self._scroll_bottom)

    def _scroll_bottom(self):
        self._bottom_queued = False
        if self._stick:
            adj = self.scroller.get_vadjustment()
            adj.set_value(adj.get_upper() - adj.get_page_size())
        if self._stats is not None and self._stats["t0"] is not None:
            self._stats["last_ms"] = (time.monotonic() - self._stats["t0"]) * 1000
            self._stats["t0"] = None
        return GLib.SOURCE_REMOVE

    def _track_bottom(self, adj):
        if self._bottom_queued:
            return  # still catching up with new content, not the owner scrolling away
        self._stick = adj.get_value() >= adj.get_upper() - adj.get_page_size() - 24

    def _append(self, widget: Gtk.Widget) -> None:
        if self._stats is None:
            self.list.append(widget)
            return
        st = self._stats
        st["t0"] = time.monotonic()  # until the scroll that shows it has run
        self.list.append(widget)
        st["messages"] += 1
        if not self._stick:  # no scroll follows: the append alone
            st["last_ms"], st["t0"] = (time.monotonic() - st["t0"]) * 1000, None
        if st["messages"] % STATS_EVERY == 0:
            self._log_stats()

    # --- measurement hook (TUXBUTLER_APP_STATS=1) ------------------------------------------
    def _count_widgets(self, w: Gtk.Widget) -> int:
        n, child = 1, w.get_first_child()
        while child is not None:
            n += self._count_widgets(child)
            child = child.get_next_sibling()
        return n

    def _log_stats(self) -> None:
        st = self._stats
        print(stats_line(st["messages"], self._count_widgets(self.list) - 1, rss_bytes(),
                         st["last_ms"]), file=sys.stderr, flush=True)

    def _stats_tick(self) -> bool:
        self._log_stats()
        return GLib.SOURCE_CONTINUE

    # --- chat history across restarts (~/.local/state/tuxbutler/chat-history.jsonl) ----------
    def _restore_history(self) -> None:
        entries = load_history()
        if not entries:
            return
        for e in entries:
            self._render(e["kind"], e["text"])
        if len(entries) >= HISTORY_KEEP:
            try:
                trim_history(entries)  # older entries out, the file does not grow without end
            except OSError:
                pass
        self.add_dim("Earlier conversation restored. New conversation (or /new) clears it.")

    def _render(self, kind: str, text: str) -> None:
        if kind == "user":
            self.add_user(text, record=False)
        elif kind == "agent":
            self.add_agent_text(text, record=False)
        elif kind == "error":
            self.add_error(text, record=False)
        else:  # tool lines and decided approval cards
            self.add_dim(text)

    def _record(self, kind: str, text: str) -> None:
        if not self._history_ok:
            return
        try:
            append_history(kind, text)
        except OSError as e:
            self._history_ok = False  # one notice, not one per message
            self.toast(f"Chat history not saved: {e.strerror or e}")

    # --- send key ---------------------------------------------------------------------------
    def _on_send_key(self, act, value) -> None:
        act.set_state(value)
        self.send_key = SEND_CTRL_ENTER if value.get_boolean() else SEND_ENTER
        self._show_send_key()
        try:
            save_send_key(self.send_key)
        except OSError as e:
            self.toast(f"Setting not saved: {e.strerror or e}")

    def _show_send_key(self) -> None:
        ctrl = self.send_key == SEND_CTRL_ENTER
        self.send_btn.set_tooltip_text("Send (Ctrl+Enter)" if ctrl else "Send (Enter)")
        if self.hint is not None and self.hint.get_parent() is self.list:
            self.list.remove(self.hint)
        self.hint = _label(send_hint(self.send_key), "dim-label", "caption")
        self._append(self.hint)

    # --- text size ------------------------------------------------------------------------
    def change_font(self, step: int) -> None:
        scale = next_font_scale(self.font_scale, step)
        if scale == self.font_scale and step != 0:
            return
        self.font_scale = scale
        self.font_css.load_from_string(font_css(scale))
        try:
            save_font_scale(scale)
        except OSError as e:
            self.toast(f"Text size not saved: {e.strerror or e}")

    def add_user(self, text: str, record: bool = True) -> None:
        if record:
            self._record("user", text)
        self._stick = True  # own message: jump back down
        lab = _label(text)
        lab.add_css_class("tb-user")
        lab.set_halign(Gtk.Align.END)
        lab.set_margin_start(80)
        self._append(lab)

    def add_agent_text(self, text: str, record: bool = True) -> None:
        if record:
            self._record("agent", text)
        lab = _label(link_markup(plain_text(text)), markup=True)
        lab.connect("activate-link", self._on_link)
        self._append(lab)

    def _on_link(self, _label, uri: str) -> bool:
        """Links from the agent never open by themselves: the owner sees scheme and host
        (punycode for IDN) and confirms. True = GTK does not open it on its own."""
        link = check_link(uri)
        if not link.ok:
            self.toast(f"Link not opened: {link.reason}")
            return True
        dlg = Adw.AlertDialog(heading="Open this link?",
                              body=f"{link.shown}\n\nThe agent wrote this link. It opens in your browser.")
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("open", "Open")
        dlg.set_default_response("cancel")
        dlg.set_close_response("cancel")

        def done(_dlg, response):
            if response == "open":
                Gtk.UriLauncher.new(link.url).launch(self, None, None, None)
        dlg.connect("response", done)
        dlg.present(self)
        return True

    def add_dim(self, text: str) -> None:
        self._append(_label(text, "dim-label", "caption"))

    def add_tool(self, text: str) -> None:
        self._record("tool", text)
        self.add_dim(text)

    def add_error(self, text: str, record: bool = True) -> None:
        if record:
            self._record("error", text)
        self._append(_label(f"! {text}", "error"))

    def add_card(self, prompt: Prompt, fut: Future) -> None:
        if fut.done():  # stopped or expired before it could be shown
            return
        try:
            card = Card(prompt, fut)
        except Exception as e:  # noqa: BLE001 - a card that cannot be drawn must not hang
            # Visible in the chat and in the owner log, and answered no: otherwise the
            # request waits for a click on a card nobody sees (round 4, GTK 3 call).
            print(f"tuxbutler-app: approval card failed: {e!r}", file=sys.stderr)
            self._stick = True
            butler, exc = self.session.butler, e

            def work():  # the owner log fsyncs: not on the main loop
                _idle(self.add_error, strip_controls(card_failed(butler, prompt, fut, exc)))
            _background(work)
            return
        prompt.handle = card
        self._stick = True  # a question must be seen
        self._append(card)
        self.notify_owner("approval", "tuxbutler needs your approval", strip_controls(prompt.title))

    def card_decided(self, prompt: Prompt, result: str, warning: str = "") -> None:
        card = prompt.handle
        if card is None:
            if result or warning:
                self.add_tool(f"→ {result} {warning}".strip())
            return
        text = {"approved": "Allowed.", "denied": "Denied.", "ok": "Done."}.get(result, result.capitalize())
        card.show_result(text or "Not delivered.", warning)
        # In the restored chat a decided card is one line: what was asked, what came of it.
        what = prompt.command.splitlines()[0] if prompt.kind == "elevated" else prompt.title
        self._record("card", f"Approval: {strip_controls(what)} → {text or 'Not delivered.'} {warning}".strip())

    # --- turns ------------------------------------------------------------------------
    def _on_key(self, ctrl, keyval, keycode, state):
        if keyval not in (Gdk.KEY_Return, Gdk.KEY_KP_Enter):
            return False
        if sends_on_enter(self.send_key, bool(state & Gdk.ModifierType.CONTROL_MASK),
                          bool(state & Gdk.ModifierType.SHIFT_MASK)):
            self.send()
            return True
        return False  # the text view inserts the new line

    def set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.send_btn.set_visible(not busy)
        self.stop_btn.set_visible(busy)
        self.new_btn.set_sensitive(not busy)

    def send(self) -> None:
        buf = self.input.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False).strip()
        if not text or self.busy:
            return
        buf.set_text("")
        if text.lower() in EXIT_WORDS:
            self.close()
            return
        if text == "/new":  # as in the terminal chat
            self.new_conversation()
            return
        self.add_user(text)
        self.set_busy(True)
        _background(self._run_turn, text)

    def _run_turn(self, text: str) -> None:
        try:
            self.session.turn(text)
        except Unavailable as e:
            self.session.ui.turn_done("unavailable", str(e))
        except Exception as e:  # never leave the window busy
            self.session.ui.turn_done("error", f"internal error: {type(e).__name__}: {e}")

    def stop(self) -> None:
        self.stop_btn.set_sensitive(False)
        _background(self.session.stop)

    def on_turn_done(self, status: str, detail: str) -> None:
        self.set_busy(False)
        self.stop_btn.set_sensitive(True)
        if status == "cancelled":
            self.add_dim("(stopped)")
        elif status == "lost":
            self.add_error(f"connection lost: {detail}")
        elif status in ("busy", "error", "unavailable"):
            self.add_error(detail)
        if status != "ok":
            self.refresh_status()
        self.notify_owner("turn_done", "tuxbutler has answered", "")

    def new_conversation(self) -> None:
        if self.busy:
            return

        def work():
            try:
                self.session.new()
            except (Unavailable, OSError) as e:
                _idle(self.add_error, str(e))
                return
            _idle(self._cleared)
        _background(work)

    def _cleared(self) -> None:
        child = self.list.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            if not (isinstance(child, Card) and not child.fut.done()):
                self.list.remove(child)  # open approval cards stay: they are not part of the chat
            child = nxt
        try:
            clear_history()
            self._history_ok = True
        except OSError as e:
            self.toast(f"Saved chat history not cleared: {e.strerror or e}")
        self.add_dim("New conversation.")
        self._show_send_key()

    # --- status, notifications --------------------------------------------------------
    def refresh_status(self) -> None:
        def work():
            try:
                st = self.session.status()
            except (Unavailable, OSError, ValueError) as e:
                _idle(self._show_status, False, str(e))
                return
            if not st.get("installed"):
                _idle(self._show_status, False, "Claude Code is not installed for the agent. Run the setup again.")
            elif not st.get("logged_in"):
                _idle(self._show_status, False, "The agent is not signed in yet. Run once in a terminal: "
                                                "sudo tuxbutler-login")
            else:
                _idle(self._show_status, True, "")
        _background(work)

    def _show_status(self, ok: bool, problem: str) -> None:
        self.heading.set_subtitle("agent ready" if ok else "agent not available")
        self.status_banner.set_title(GLib.markup_escape_text(problem))
        self.status_banner.set_revealed(not ok)

    def dismiss_xorg_hint(self) -> None:
        self.xorg_banner.set_revealed(False)
        path = _state_file("xorg-hint-dismissed")
        try:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            open(path, "a").close()
        except OSError:
            pass  # shown again next start; nothing worse

    def notify_owner(self, kind: str, title: str, body: str) -> None:
        if not should_notify(kind, self.is_active()):
            return
        n = Gio.Notification.new(title)
        if body:
            n.set_body(body)
        if kind == "approval":
            n.set_priority(Gio.NotificationPriority.HIGH)
        self.app.send_notification(kind, n)

    def _poll(self) -> bool:
        if not self.session.busy:  # during a turn the session polls every second itself
            _background(self.session.approvals.check)
        return GLib.SOURCE_CONTINUE

    def _on_close(self, *_):
        GLib.source_remove(self._poll_id)
        if self._stats_id is not None:
            GLib.source_remove(self._stats_id)
        self.session.stop()
        return False

    # --- undo and logs ----------------------------------------------------------------
    def undo_last(self) -> None:
        def work():
            try:
                r = self.session.butler.last_change()
            except OSError as e:
                _idle(self.toast, f"Undo not possible: {e}")
                return
            _idle(self._confirm_undo, r)
        _background(work)

    def _confirm_undo(self, r: dict | None) -> None:
        if r is None:
            self.toast("Nothing to undo.")
            return
        dlg = Adw.AlertDialog(heading="Undo this change?", body=str(r.get("summary") or ""))
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("undo", "Undo")
        dlg.set_response_appearance("undo", Adw.ResponseAppearance.DESTRUCTIVE)
        dlg.set_default_response("cancel")
        dlg.set_close_response("cancel")

        def done(_dlg, response):
            if response != "undo":
                return

            def work():
                res = self.session.butler.undo_last()
                _idle(self.toast, res.get("output") or f"Undo failed: {res.get('error')}")
            _background(work)
        dlg.connect("response", done)
        dlg.present(self)

    def toast(self, text: str) -> None:
        self.toasts.add_toast(Adw.Toast(title=GLib.markup_escape_text(text), timeout=5))

    def _log_window(self, title: str, load) -> None:
        win = Adw.Window(title=title, transient_for=self, modal=True, default_width=720,
                         default_height=520)
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        text = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                            wrap_mode=Gtk.WrapMode.NONE, top_margin=8, bottom_margin=8,
                            left_margin=10, right_margin=10)
        text.get_buffer().set_text("Loading …")
        sw = Gtk.ScrolledWindow(vexpand=True)
        sw.set_child(text)
        view.set_content(sw)
        win.set_content(view)
        win.present()

        def work():
            try:
                lines = load()
            except (Unavailable, OSError) as e:
                lines = [f"Not available: {e}"]
            body = strip_controls("\n".join(lines)) or "Nothing yet."
            # GTK objects only on the main loop: get_buffer() runs there too.
            _idle(lambda: text.get_buffer().set_text(body))
        _background(work)

    def show_changelog(self) -> None:
        self._log_window("Change log", lambda: [audit_line(r) for r in self.session.audit_tail(100)])

    def show_butler_log(self) -> None:
        self._log_window("My account changes",
                         lambda: [butler_line(r) for r in self.session.butler.history(100)])


class App(Adw.Application):
    def __init__(self, chat_path: str = CHAT_SOCK, approve_path: str = APPROVE_SOCK):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.chat_path, self.approve_path = chat_path, approve_path
        self.window: Window | None = None
        about = Gio.SimpleAction.new("about", None)
        about.connect("activate", lambda *_: self.show_about())
        self.add_action(about)

    def do_startup(self):
        Adw.Application.do_startup(self)
        css = Gtk.CssProvider()
        css.load_from_string(CSS)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        for action, keys in (("win.zoom-in", ["<Control>plus", "<Control>equal", "<Control>KP_Add"]),
                             ("win.zoom-out", ["<Control>minus", "<Control>KP_Subtract"]),
                             ("win.zoom-reset", ["<Control>0", "<Control>KP_0"])):
            self.set_accels_for_action(action, keys)

    def do_activate(self):
        # Single instance: a second start lands here in the first process.
        if self.window is None:
            self.window = Window(self)
        self.window.present()

    def show_about(self):
        about = Adw.AboutDialog(application_name="tuxbutler", version=__version__,
                                application_icon=APP_ID,
                                comments="Your computer's administrator, without access to your data.",
                                website="https://istarium.eu",
                                license_type=Gtk.License.CUSTOM,
                                license="PolyForm Noncommercial 1.0.0",
                                developer_name="ISTARIUM")
        about.present(self.window)


def main(argv=None) -> int:
    # init_check() alone can report success without a display (seen with PyGObject on 24.04).
    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        print("tuxbutler-app needs a desktop session (no display found). "
              "In a terminal use: tuxbutler chat", file=sys.stderr)
        return 1
    # No options of its own yet; GApplication gets only the program name.
    return App().run([sys.argv[0]])
