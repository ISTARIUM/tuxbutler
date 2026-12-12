# Concept: from admin to butler (2026-12-12)

Status: §3 to §5 implemented 2026-12-12 (code: `butler.py`, `broker.py` elevated tier,
`session.py`/`app.py`), not yet tested on hardware. Implementation notes in §9. Builds on `spec.md` rev. 5.

## 1. Goal

Two roles in one tool:
1. **Admin** (system side, exists today): updates, packages, services, logs, diagnosis,
   through the root broker and its whitelist.
2. **Butler** (owner side, new): takes the small daily annoyances off the owner's hands
   (shortcuts, theme, default apps, autostart, mouse, display) so the owner never needs
   a terminal.

Plus a small desktop app that replaces the terminal chat.

The core promise stays: **the agent never reads the owner's data.** Everything below is
built so that promise is enforced by the system, not by the prompt.

**Fixed scope (owner, 2026-12-12, not up for decision):** tuxbutler administers the system
and the account settings, nothing else. Documents, browser profiles, mail, keyrings and keys
are off limits for good, at every level and in every mode. Anyone who wants an AI helper
for their own files installs a separate agent under their own account; that is their
decision and not part of tuxbutler.

## 2. Where we are

1. System changes: whitelist actions, tiers `read` / `change` / `confirm` / `never`,
   approval only local via `approve.sock`.
2. Owner account: unreachable by design (agent is user `tuxbutler`, homes `0700`, AppArmor).
3. Front end: terminal chat (`tuxbutler chat`).

## 3. Owner settings (butler)

Key idea: the agent never touches the owner account itself. It **proposes** a typed user
action; the owner's own front end (chat client or app, running as the owner) executes it
after a local approval. The agent sees only the result ("done" / error), never files.

### 3.1 Ladder
| Level | What | Approval | Examples |
|---|---|---|---|
| U1 settings | gsettings/dconf keys from an allowlist of schemas, read current value + set | one click per change | shortcuts, dark mode, wallpaper from system set, mouse/touchpad, night light, dock, scaling, fonts, power profile |
| U2 desktop integration | `.desktop` files, autostart entries, default apps (mime), GNOME extensions on/off | one click, shows what is created | "open PDFs with Okular", "start Signal at login" |
| U3 app config files | single files under `~/.config/<app>/` from an allowlist of apps | click + diff shown first | editor or terminal config |
| never (fixed boundary, see §1) | documents, browser profiles, mail, keyrings, `~/.ssh`, `~/.gnupg`, shell history, any free command in the account | - | - |

1. Every user action is logged in the owner's own log (readable by the owner, not the agent).
2. Every change stores the old value, so "undo the last change" works without snapshots.
3. U3 is the first level where content of the account becomes visible to the agent (the
   diff). Owner decision 2026-12-12: build U1 to U3 together. U3 stays limited to the app
   allowlist; documents, browser, mail and keys remain out (§1).

### 3.2 Why not "full access to my account"
A free shell in the owner account can read every file the owner can read. That ends the
core promise and opens the door for prompt injection (a web page or log text that makes the
agent "help" by uploading a file). The ladder covers the daily annoyances without that.

## 4. System side: extended approval

Today anything outside the whitelist is impossible. Proposal: a new tier **`elevated`** for
free commands the whitelist does not cover yet, fenced by the kernel instead of the prompt.

1. **Agent proposes** a command plus a plain-language reason. Shown verbatim to the owner.
2. **Two approvals**: click in the app, then the owner's password (polkit). The agent can
   do neither.
3. **Runs in a cage**: a transient systemd unit with
   1. no access to homes, `/media`, `/mnt`, `/run/media` (`ProtectHome`, inaccessible paths),
   2. no block devices (`DevicePolicy=closed`): no partitions, no other operating systems,
   3. no firmware: EFI variables, TPM, Secure Boot, BIOS settings unreachable, `/boot/efi`
      read-only,
   4. no mounting, no kernel modules, no clock changes,
   5. time limit, output captured.
4. **Snapshot before**, audit entry with the full command and both approvals.
5. Each `elevated` command that turns out useful becomes a regular whitelist action later.
   `elevated` is the learning channel, not the normal way.

What stays `never`, also with `elevated`: partition table, filesystems, other OS entries in
the boot menu, firmware/BIOS, TPM, Secure Boot, user creation/password changes, disabling
tuxbutler's own fences.

## 5. Desktop app

A small window instead of the terminal.

1. Chat with history, normal copy/paste, links clickable, longer texts readable.
2. Approval cards in the chat: what, why, risk; buttons Allow / Deny; for `elevated` the
   password prompt comes from the system.
3. Butler executor: the app runs as the owner and executes approved U1/U2 actions.
4. Status: pending updates, free disk, last actions (from the audit log), one-click undo.
5. Notifications when the daily check finds something, also with the window closed.
6. Same sockets as the CLI (`chat.sock`, `approve.sock`); the terminal chat stays as fallback.

Technology: GTK 4 + libadwaita via `python3-gi`, preinstalled on Ubuntu 24.04 desktop, looks
native, no extra download. Breaks "stdlib only" for the app alone; broker and agent stay
stdlib. Alternative (local web page in the browser) rejected: browser sandbox, extra port,
looks foreign.

Display server: the app must work on both Wayland and the Xorg session (some users need Xorg,
e.g. dictation tools that type into other windows; the owner's test laptop runs Xorg). GTK 4,
gsettings and notifications work on both. What differs:

1. X11 has no isolation between clients: any program in the session can read keystrokes and
   fake clicks. An approval click alone is therefore weaker on Xorg; `elevated` keeps the
   system password prompt (polkit) as the second factor, and the app should hint that Wayland
   is the safer session.
2. The agent user must never reach the owner's display: X auth cookie stays in the owner's
   home, no `xhost` entry for it, AppArmor denies the X11 sockets. New security test.
3. U1 differences: fractional scaling is a different key on Xorg, some extensions behave
   differently. The butler reads the session type before proposing display settings.
4. Ubuntu 24.04 still ships the Xorg session; newer Ubuntu releases dropped it for GNOME.
   Fine for v1 (24.04 only), revisit for later targets.

## 6. Order

1. App skeleton: chat window + approval cards (replaces terminal, solves copy/paste).
2. Butler U1 (settings allowlist), U2 (desktop integration) and U3 (app config files),
   executed by the app.
3. Tier `elevated` with cage and polkit.
4. Later: notifications without open window, localisation of the UI.

## 7. Owner decisions (2026-12-12)

1. App uses GTK 4/libadwaita via `python3-gi`: yes. Broker and agent stay stdlib only.
2. Ladder: U1, U2 and U3 in one go.
3. `elevated` with two approvals (click + password): yes. `never` list as in §4, no additions.

## 8. Idea for discussion: managed machines without root (owner, 2026-12-12)

Observation: the split (system side as user `tuxbutler`, butler side as the owner) means the
butler needs no root. So the same design could serve a company laptop where the user has only
a normal account: butler U1/U2 work, system actions are simply not granted.

1. **Fits the design:** U1/U2 run as the user anyway. dconf locks set by IT are respected by
   gsettings, so the butler cannot override company policy.
2. **Install needs root once:** user `tuxbutler`, broker and units are system parts. In a
   company IT installs the package; a policy file owned by root (e.g. `/etc/tuxbutler/policy`)
   sets which tiers exist on that machine: e.g. only `read` (diagnose, explain) plus butler,
   no `change`/`confirm`/`elevated`. Not changeable by user or agent.
3. **No pure user mode (owner, 2026-12-12):** without an install by IT the agent would run
   as the user and reach the user's files. That breaks the fixed boundary (§1), so it is out
   of scope. tuxbutler always needs its own system user; a user-account-only agent is a
   different product the user would choose and install separately.
4. **Helpdesk value:** read-only diagnose + "send this report to IT" instead of a ticket
   saying "it doesn't work".
5. **What a company will ask for:** own model endpoint (Bedrock/Vertex/Azure instead of a
   personal account), no log text leaving the machine unfiltered, audit forwarding to their
   SIEM, central rollout and config, a licence model.
6. Not now: personal use first. Revisit after the app and U1/U2 exist.

## 9. Implementation notes (2026-12-12)

1. **Butler route:** the agent calls `user_*` tools; `tuxbutler-mcp` sends them to agentd
   (`butler.sock`, agent user only), agentd hands them as a `butler` event to the chat client
   of the running turn, the client (`butler.py`, running as the owner) executes after the
   owner's click and answers with `butler_result`. No broker involved; no open chat, no butler.
2. **Read tier without click:** gsettings of allowlisted schemas, app list, autostart and
   extension lists. Config file reads (U3) need a click. Custom shortcuts only launch an
   installed app (`gtk-launch <id>`), autostart only copies installed `.desktop` files: no free
   command reaches the account. U3 config files: micro, htop, fontconfig, gtk `settings.ini`
   (without `gtk-modules`) as whole files. kitty, alacritty, foot, ghostty, VS Code
   (`Code/User/settings.json`), nano and mpv only through a per-app key allowlist
   (`configkeys.py`): each file is parsed in its own format (alacritty via `tomllib`, VS Code
   JSON with comments, else refused), every key that differs between old and new content must
   be on the list (fonts, sizes, colours, opacity, cursor, scrollback, wrapping, autosave).
   Unknown keys, include/import directives anywhere in the new content, and whatever could
   start a program (shell, key bindings, hints, scripts, url launchers, `terminal.integrated.*`,
   `*.path`, tasks) are refused. The owner's own unchanged lines are left as they are.
3. **Owner log + undo:** `~/.local/state/tuxbutler/butler.jsonl` with old and new values; undo
   refuses if the owner changed the thing since (settings, extensions, default app, autostart
   incl. the system-autostart override, `shortcut_add`, config files).
4. **elevated:** approve.sock approval plus `pkcheck` against the approving process (polkit
   `auth_admin`, no keep); `/etc` tarball + dpkg selections before; transient unit with
   `ProtectHome`, closed devices, no modules/clock/mount, no `CAP_SYS_PTRACE` (else
   `/proc/1/root` leads back into the homes), no system bus, `/run/tuxbutler` hidden (else root
   in the cage could approve on approve.sock). Since the review 2026-12-12 also: no
   `CAP_DAC_READ_SEARCH`/`CAP_BPF`/`CAP_PERFMON`, no `open_by_handle_at`/`bpf`/`perf_event_open`/
   kexec, `PrivateTmp`, container/snap daemon sockets hidden, read-only polkit files + `pkcheck`,
   loader, PAM, session/shell startup, unit dirs and cron. Side effect: elevated commands cannot
   install packages that ship units or PAM files; that is `pkg.install`'s job anyway.
5. **Honest limit of the cage:** it fences mistakes and the obvious paths, not a determined
   root command. The rest of writable `/usr` (binaries, libraries) still lets a command leave
   something that runs later outside the cage. The real gate is the owner reading the verbatim command and
   typing the password. The never-word list is a guard rail with false positives
   (e.g. `cat /etc/passwd`); the cage also blocks setuid installs and sysctl.
6. **App:** `session.py` is the GUI-free controller under both the terminal chat and the GTK
   app; only `app.py` imports gi. AppArmor now also denies the agent X11/ICE sockets (path and
   abstract), security test `test_display_isolation.py`.
