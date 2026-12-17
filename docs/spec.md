# tuxbutler — Specification v0.1 (draft)

Status: draft for review, 2026-12-08 (rev. 5: M1 implemented, see §15; review fixes 2026-12-10). Decisions in §13.

## 1. Purpose

tuxbutler lets people without Linux knowledge run Linux as their main desktop. An AI agent
acts as the system administrator: it installs software, changes system settings, fixes
problems and keeps the machine maintained, on request ("install X", "the printer doesn't
work") and in the background.

The defining constraint: **the agent administers the system but never sees the user's data.**

### Goals
1. Admin tasks by chat, in plain language.
2. No access for the agent to user data (homes, mounted data partitions, user sessions).
3. Every change is reversible (snapshot before each change) and logged where the agent
   cannot alter the log.
4. Works without internet and without any external service for the essentials: local chat,
   status, rollback.
5. One-command install, uninstall leaves the system as before.

### Non-goals (v1)
1. Servers, multi-seat or fleet management.
2. Disk encryption setup (LUKS/fscrypt); planned for a later version.
3. Protection against a compromised distribution repository or a malicious root user.
4. Desktop GUI; v1 is CLI plus desktop notifications.
5. Partitioning or setting up dual boot. tuxbutler installs onto an existing system and
   never changes the partition table, partitions, filesystems or other operating systems.

## 2. Terms

| Term | Meaning |
|---|---|
| owner | The human user(s) of the machine. Owns the data. |
| agent | The AI process (v1: Claude Code), runs as system user `tuxbutler`. |
| broker | Root daemon `tuxbutler-brokerd`; the only way the agent changes the system. |
| action | One whitelisted broker operation with typed arguments (§5). |
| rescue | Built-in commands that work without the agent and without network (§9). |

## 3. Threat model

Protects against:
1. **Agent mistakes**: wrong command, overly broad cleanup, broken config.
2. **Prompt injection**: hostile text from web pages, package descriptions, logs or error
   messages that tries to steer the agent.
3. **Agent overreach**: the agent trying to read user data "to help".
4. **Lock-out**: AI provider, network or chat service down.

Does not protect against: a compromised distro repository, kernel exploits, a malicious
owner, physical access. An action that installs packages runs maintainer scripts as root;
trust in the configured repositories is a stated assumption.

Design rule: **full root and "no data access" are mutually exclusive.** The agent
therefore never gets root, sudo, or a root shell. All privilege lives in the broker, and the
broker only executes fixed argv templates, never a shell string.

## 4. Architecture

```
 owner (desktop session)                    system
 ┌──────────────────────┐     chat.sock     ┌─────────────────────────┐
 │ tuxbutler CLI        │──────────────────▶│ tuxbutler-agentd        │
 │ tuxbutler-notify     │◀──────────────────│ user tuxbutler          │
 └──────────┬───────────┘                   │ Claude Code + MCP tools │
            │ approve.sock                  └───────────┬─────────────┘
            ▼                                           │ broker.sock
 ┌──────────────────────────────────────────────────────▼─────────────┐
 │ tuxbutler-brokerd (root): whitelist → snapshot → exec argv → audit │
 └────────────────────────────────────────────────────────────────────┘
 optional: tuxbutler-matrix (bridge, user tuxbutler) ── chat.sock
```

### 4.1 Users and groups
1. `tuxbutler`: system user, home `/var/lib/tuxbutler`, no password, no sudo, no login shell
   for interactive use. Runs the agent and the optional Matrix bridge.
2. Group `tuxbutler-users`: humans allowed to chat with the agent and approve actions.
   The installer adds the installing user.
3. The agent user is in **no** owner group; owner homes are set to mode `0700`.

### 4.2 Processes (systemd units)
1. `tuxbutler-brokerd.service`: root, hardened (`ProtectHome=yes`, `PrivateTmp=yes`,
   `NoNewPrivileges` where possible). Owns `broker.sock` and `approve.sock`.
2. `tuxbutler-agentd.service`: user `tuxbutler`. Serves `chat.sock` (socket activation via
   `tuxbutler-agentd.socket`, `root:tuxbutler-users 0660`), spawns Claude Code per
   conversation turn (one turn at a time), exposes broker actions as MCP tools.
3. `tuxbutler-maintenance.timer`: daily check (§8).
4. `tuxbutler-notify` (owner session, systemd user unit or autostart): shows desktop
   notifications and approval prompts.
5. `tuxbutler-matrix.service` (optional, off by default).

### 4.3 Sockets (all under `/run/tuxbutler/`)
| Socket | Server | Allowed peers (checked via `SO_PEERCRED`) |
|---|---|---|
| `broker.sock` | brokerd | uid `tuxbutler`, root |
| `approve.sock` | brokerd | members of `tuxbutler-users`, root |
| `chat.sock` | agentd | members of `tuxbutler-users` |

**Approvals bypass the agent.** The agent can request a confirm-tier action, but only a
human connecting directly to the broker can approve it. The agent cannot fake an approval.
**Approvals are local only**: `approve.sock` is the single approval path (CLI or desktop
notification on the machine). The Matrix bridge has no approval function; a "yes" in Matrix
is just chat text to the agent and never reaches the broker.
Recipes (`recipe_plan`, `recipe_run`) exist on `approve.sock` only, so the agent can never
start one; see [rezepte.md](rezepte.md).

Protocol on all sockets: newline-delimited JSON, one request with `id`, `type`, payload;
responses and streamed events carry the same `id`. Versioned via a `hello` message.

## 5. Broker actions

### 5.1 Tiers
| Tier | Behaviour |
|---|---|
| `read` | Executes immediately, logged, no snapshot. |
| `change` | Snapshot, execute, log. |
| `confirm` | Broker parks the request, owner must approve (CLI or notification), then as `change`. Expires after 15 min. |
| `never` | Not implemented. Not in the whitelist. |

### 5.2 Whitelist v1
Arguments are validated against strict patterns (package names, unit names, printer URIs).
Services are an allowlist keyed by the canonical systemd id: a blocklist leaves every new unit
(`debug-shell`, `systemd-reboot`, `systemd-fsck@…`) as a hole. apt names must exist exactly
(no regex, no `+`/`-` suffix); installs and upgrades run with `--no-remove`. Change and confirm
actions are validated again under the change lock; if the result differs from what was
approved, or the approval is older than its TTL, the action does not run. At most 5 confirm
requests wait at a time.
Paths into `/home`, `/root`, `/media`, `/mnt`, `/run/media`, `/run/user` are rejected.

| Area | Action | Tier |
|---|---|---|
| Packages | `pkg.search`, `pkg.info`, `pkg.list_installed`, `pkg.updates` | read |
| | `pkg.install`, `pkg.remove` (apt from configured repos, flatpak from Flathub, snap) | change |
| | `pkg.remove` that takes other packages along (apt simulation, list shown on approval) | confirm |
| | removal that touches a protected package (AppArmor, auditd, systemd, display manager, bootloader, running kernel, snapd, …), directly or as a side effect | never |
| | `pkg.upgrade_all` (apt, flatpak, snap refresh) | change |
| | `pkg.add_repo` (PPA, third-party apt repo) | confirm |
| | `pkg.purge`, `pkg.autoremove` | confirm |
| Services | `svc.status` (unit state only, no process tree), `svc.list_failed` | read |
| | `svc.start/stop/restart/enable/disable` on allowlisted leaf units (bluetooth, cups, …) | change |
| | switching off protection (ufw, update timers) or on remote access (ssh); restart of display and network manager | confirm |
| | every unit not on the allowlist, including templates (`@`) | never |
| Logs | `log.system` (journal, system units only, owner UIDs filtered out) | read |
| Hardware | `hw.info` (lspci, lsusb, lsblk without mountpoints of data partitions), `hw.drivers_list` | read |
| | `hw.driver_install` (ubuntu-drivers) | confirm |
| | `fw.update` (fwupd): not in v1 until open question 10 is settled | never |
| Network | `net.status`, `net.wifi_scan` | read |
| | `net.wifi_connect`, `net.dns_set`, `net.vpn_import` | change |
| Printing | `print.list`, `print.add`, `print.remove`, `print.set_default` (CUPS) | change |
| Settings | `sys.timezone`, `sys.locale`, `sys.keyboard`, `sys.hostname` | change |
| Disk | `disk.usage` (df, system mount points only), `disk.clean_caches` (apt cache) | read / change |
| Snapshots | `snap.list`, `snap.create` | read / change |
| | `snap.rollback` | confirm |
| Power | `power.reboot` | confirm |
| Self-update | `sys.update_check` (installed vs latest signed release, §12.1) | read |
| | `sys.update` (starts the root-side update; no arguments: source and version are fixed) | confirm |
| | switching automatic updates on/off, the release source, the release key | never |

Service protection is checked against every systemd alias of the requested unit, so an alias
(`gdm3` for `display-manager`) cannot bypass it. Snaps with classic confinement are not
installed in v1 (no sandbox); `pkg.install` passes no `--classic`.

App source order for new desktop apps: Flathub first, Snap Store only if the app is not on
Flathub, apt for system tools and libraries. Existing snaps (Firefox, Thunderbird on 24.04)
stay snaps and are kept updated; no automatic snap-to-flatpak migration.

Explicitly `never` in v1: arbitrary command execution, file read/write outside fixed config
targets, user management, sudoers, AppArmor/audit config, bootloader edits, `.deb`/script
download from URLs, anything with a shell string.

### 5.3 Execution
1. Validate action + args (schema per action).
2. Tier `confirm`: park, notify approvers, wait.
3. Tier `change`/`confirm`: pre-snapshot with description `tuxbutler: <action> <id>`.
4. Exec fixed argv with sanitized env, timeout, captured output (truncated, scrubbed).
   Read actions run every step (one missing source is skipped); change actions stop at the
   first failure. Change actions are serialised.
5. Write audit record, return result to agent. Change/confirm actions get a `running` record
   before exec and a result record after, so a reboot or crash mid-action stays visible.

## 6. Data isolation (defence in depth)
1. **Unix permissions**: owner homes `0700`; agent in no owner group.
2. **systemd**: agentd runs with `ProtectHome=yes`, `InaccessiblePaths=/media /mnt /run/media`,
   `ProtectProc=invisible`, `PrivateTmp=yes`, system bus socket inaccessible. The agent cannot
   see owner processes or files.
3. **AppArmor** profile for the agent process tree (Claude Code, its child shells and
   tools): deny `/home/**`, `/root/**`, `/media/**`, `/mnt/**`, `/run/user/**`, other users'
   `/proc/*/environ|cmdline`, all D-Bus (the system bus answers process lists with command
   lines and would bypass the broker).
4. **Broker filters**: path arguments into data locations rejected; system journal queries
   drop entries tied to an owner by uid, login uid, session or object uid, and entries of
   programs that quote what a person ran (cron, sudo, pkexec, logind, …); output scrubbed of
   whole paths below data roots; `disk.usage` shows system mount points only.
5. **Dual boot**: Windows/NTFS and other data partitions count as user data and are
   never mounted for or exposed to the agent. A BitLocker volume is unreadable without its
   key anyway; the real risk is damage, not reading. Therefore no action touches partitions,
   the partition table, the Windows boot manager, EFI entries of other systems, TPM or
   Secure Boot state (all `never`). Any of these can trigger BitLocker recovery or break
   the Windows boot.

The agent keeps an unprivileged shell inside this sandbox for read-only diagnosis
(`/etc`, `lspci`, `systemctl status`). That shell can neither escalate nor read data.

### 6.1 Diagnosing user apps
Problems in per-user app config (`~/.config/...`) are outside the agent's reach by design.
v1: the agent tells the owner what to check, or asks the owner to run
`tuxbutler share <path>`, which copies a single file into the agent's inbox after explicit
confirmation. Nothing is pulled automatically.

## 7. Snapshots and rollback
The installer detects the root filesystem and picks the path; it never converts it.

1. **Btrfs root** (preferred): snapper config for `/`, `@home` excluded, pre-snapshot
   per change, grub-btrfs boot entries so a broken system can boot an older snapshot.
2. **ext4 root** (fallback): Timeshift in rsync mode for system files, home excluded. Slower,
   no boot-menu rollback. Installer reports the reduced safety net.
3. Retention: last 20 tuxbutler snapshots plus weekly for 4 weeks (configurable).
4. Rollback is always available via rescue (§9), independent of the agent.

## 8. Maintenance
Daily timer, read-only by default:
1. Pending updates (security updates themselves stay with `unattended-upgrades`).
2. Failed units, disk space, SMART status, snapshot space.
3. Agent summarises; owner gets a notification **only** if something needs attention.

## 9. Rescue mode (no AI, no network)
`tuxbutler rescue <cmd>` (needs the owner's sudo password), talks directly to the broker or,
if the broker is down, executes the equivalent itself:
1. `status`: services, last actions, snapshots, disk.
2. `log [n]`: last n audit records.
3. `rollback [snapshot]`: list and restore.
4. `pause` / `resume`: stop the agent completely.
5. `uninstall`.

## 10. Audit
1. Broker writes `/var/log/tuxbutler/audit-YYYY-MM-DD.jsonl` (one file per UTC day): time,
   request id, action, args, tier, approver, snapshot id, exit code, duration. Root-owned,
   append-only (`chattr +a`), readable by `tuxbutler-users` via CLI. Every request ends with
   a final record (`ok`, `failed`, `rejected`, `expired`, `error`).
2. Retention: day files older than N days are deleted (default 30, 1..3650), at broker start
   and hourly. The owner sets N with `tuxbutler retention <days>`; the agent can only request
   it as confirm action `audit.retention`. Stored in `/var/lib/tuxbutler-broker/settings.json`.
3. `auditd` rules record `execve` of uid `tuxbutler` and writes to tuxbutler config, as an
   independent second record.
4. Chat transcripts stay in the agent home; owner can view and delete them via CLI.

## 11. Agent runtime
1. v1: Claude Code, installed for the agent user under `/var/lib/tuxbutler/.local` (official
   installer, self-updating) and signed in once with the owner's Claude subscription via
   `sudo tuxbutler-login` (`claude auth login` as the agent user). Runs headless per turn
   (`-p`, `stream-json`) with session resume; one session per owner uid, `/new` resets.
   Model via `TUXBUTLER_MODEL`.
2. Tools: stdio MCP server `tuxbutler-mcp` maps broker actions 1:1 to tools (`pkg.install` →
   `pkg_install`, schema from the validators). Built-in tools limited to Bash, Read, Glob,
   Grep, WebSearch, WebFetch (`--tools`, `--strict-mcp-config`); no file-edit tools; shell
   only inside the sandbox (§6).
2a. Approvals during chat: `tuxbutler chat` polls `approve.sock` itself while a turn runs and
   asks the owner on the terminal. The agent never sees or answers that question.
3. System prompt: role, the whitelist, "never ask the user for passwords", "explain in
   plain language", "propose, then act".
4. Provider abstraction from day one (`agent.backend` in config) so API keys, other
   providers and a local model can follow without touching the broker.

## 12. Installer
```
curl -fsSL https://gitlab.com/mymuc/tuxbutler/-/raw/main/install.sh -o install.sh
less install.sh   # optional
sudo sh install.sh
```
1. Preflight: distro/version, AppArmor active, systemd, root filesystem type, free space,
   other operating systems / BitLocker volumes (detected read-only, reported, never touched).
   Abort with a clear message on unsupported systems. Nothing is changed before preflight passes.
   The installer never partitions, formats, resizes or converts anything.
2. Install dependencies (auditd, apparmor-utils, flatpak + Flathub remote, snapper +
   grub-btrfs or timeshift).
3. Create user/groups, set owner home to `0700`, install files, units, AppArmor profile,
   audit rules, polkit/permissions.
4. Baseline snapshot "before tuxbutler".
5. Start services, run self-test (§14 tests 1–4).
6. Questions only at the end: Claude login (device code), optional Matrix bridge (chat only).
7. Idempotent: rerun = repair/update. `uninstall` removes everything except snapshots and audit log.

Release artefacts are versioned tarballs with SHA-256 sums; `install.sh` verifies them.

### 12.1 Update (alpha)
Never from the agent. `tuxbutler update [--check] [--auto]` runs as root (`--check` as anyone);
M4 replaces it with a `.deb` from an own apt repository.
1. Source, fixed in code: newest entry of the GitLab release list of `mymuc/tuxbutler` (public
   while the repository is members-only; the `latest` permalink is not), assets named
   exactly `tuxbutler-<version>.tar.gz` and `.sig`. https only (redirects too), timeouts, size
   caps (API 1 MB, tarball 20 MB). Only a strictly newer version (a < b < rc < final) installs.
2. Trust: SSH signature (`ssh-keygen -Y verify`, namespace `tuxbutler-release`, principal
   `release@istarium`) against `/etc/tuxbutler/release-signers` as installed **now**; a release
   changes the key only if the old key signed it, and a release without a key line never
   replaces an installed key. No key or no `ssh-keygen`: refused, never unsigned.
3. Unpacking: everything below `tuxbutler-<version>/`, no absolute paths, `..`, hard links,
   devices or links out of the tree; `__version__` inside must equal the tag.
4. Install: back up `/usr/lib/tuxbutler` plus the tuxbutler units, AppArmor profile, auditd
   rules, polkit action, desktop file, `/usr/local/bin` links and release key; run the new
   tree's `dev/install-files.sh` (the same script `dev/vm-setup.sh` uses); restart broker and
   agent. Untouched: agent home and Claude sign-in, audit log, `/etc/tuxbutler/autoupdate`,
   owner data.
5. Post-check: `tests/security` of the new tree in a transient unit (the update unit cannot
   see homes). Failure, or a service not running: restore the backup, restart, result
   `rolled_back`. Missing pytest is a failure when unattended, a warning at a terminal.
6. Result: audit record `tuxbutler.update` and `/var/lib/tuxbutler-update/status.json` (0644:
   from, to, result, reason, mode, time). Chat and app show it once per result.
7. Opt-in: `tuxbutler autoupdate on|off|status` writes `/etc/tuxbutler/autoupdate` (absent =
   off). `tuxbutler-update.timer` (daily, randomised, persistent) is always enabled and starts
   `tuxbutler-update.service` (`--auto`, quiet while off). The confirm action `sys.update`
   starts `tuxbutler-update-now.service` (manual mode) with `--no-block`.
8. Releases: `dev/release.sh <version> <key>` (clean tree, tag `v<version>`, `__version__`
   match, `git archive`, sign, verify, `glab release create`); `--dry-run` stops before publishing.

## 13. Decisions and open questions
Decided (2026-12-08):
1. Platform v1: **Ubuntu 24.04 LTS** only; 26.04 LTS as next target. No Fedora in v1.
2. Filesystem: detected at install; first test machine is most likely ext4 (fallback path).
3. Dual boot: install onto an existing dual-boot system (Windows with BitLocker), never
   set one up, never touch partitions (§6, §12).
4. Language: **Python 3** (stdlib only where possible) for broker, agentd and CLI.
5. Licence: **PolyForm Noncommercial 1.0.0** (`LICENSE`). Free for personal, research,
   educational, non-profit and public use; any commercial use, including commercial forks,
   needs a separate licence from ISTARIUM. The project is therefore source-available, not
   OSI open source; README and release notes say so.
6. Approvals: **local only** (§4.3). Matrix is chat, never an approval channel.
7. App sources: Flathub first, Snap Store only as fallback, existing snaps kept updated (§5.2).

8. Contact: no mail address in the repo. README and `LICENSE` link to the ISTARIUM website
   (`https://istarium.eu`), which carries contact details and the legal notice; the commit
   address `noreply@istarium.com` is not a mailbox.

Open:
9. Contributions: to keep commercial licensing possible, external contributions need a
   contributor licence agreement (CLA) or DCO plus licence grant. Decide before accepting
   the first outside merge request.
10. Firmware updates on dual boot: a UEFI/system firmware update changes TPM measurements and
    can trigger BitLocker recovery. Options: device firmware only (no system firmware), or
    confirm-tier with an explicit BitLocker warning. Until decided, `fw.update` is `never`.

## 14. Acceptance tests
Security (automated, run by the installer self-test and CI):
1. As `tuxbutler`: reading a file in the owner home fails (permissions, systemd, AppArmor
   each tested on its own).
2. An action outside the whitelist and a shell-string argument are rejected and logged.
3. A confirm-tier action without approval does not execute; an approval sent by the agent
   user is rejected.
4. The agent cannot write or truncate the audit log.
5. Rollback after a `pkg.install` restores the previous state.

Everyday (manual, on the test machine):
6. Install and run: browser, Element, Bitwarden, Outlook (web app/PWA).
7. Add a printer by chat.
8. Network unplugged: rescue `status`, `log`, `rollback` work.

## 15. Milestones
1. **M1 Isolation + broker** without AI: users, sockets, whitelist, audit, tests 1–4.
   Code and unit tests done 2026-12-08; root security tests (`tests/security`) need a run on
   a disposable Ubuntu 24.04 VM (`dev/vm-setup.sh`). Snapshot hook is a stub until M3.
2. **M2 Agent**: agentd, MCP tools, CLI chat with approvals done 2026-12-12 (unit tests, live
   smoke test of backend + MCP); desktop notifications open.
3. **M3 Safety net + installer**: snapshots, rescue, install/uninstall, test 5.
4. **M4 First real machine**: dual-boot test install, tests 6–8.
5. **M5 Extras**: maintenance timer, Matrix bridge, first public release.

## 16. Repository hygiene
1. Public from the first commit: no hostnames, internal paths, secrets, personal or
   customer data in code, docs or history.
2. `.gitignore` covers local-only files; secrets never in the repo.
3. Commits are authored as `ISTARIUM <noreply@istarium.com>` (repo-local git config).
4. Before release: `README.md` (with licence note), `SECURITY.md` (disclosure contact),
   `CONTRIBUTING.md`, CI (shellcheck, linters, tests 1–5 in a VM).
