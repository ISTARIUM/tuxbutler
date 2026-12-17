# tuxbutler

An AI agent that administers a Linux desktop for people without Linux knowledge
(installs, settings, maintenance) without access to their personal data.

> **Alpha (0.1.0a4).** Broker, isolation and terminal chat with the agent (needs a Claude
> subscription). Desktop app, butler for your account settings, the extended approval and
> recipes are built but not yet tested on real hardware. Snapshots, installer and Matrix chat follow.
> Not ready for everyday use; only install it on a machine you can afford to reset.

## Why tuxbutler

As a consultant I have always wanted to leave Windows behind, at least as my main system.
It never happened, because even after decades Linux still sends you to the terminal sooner
or later: for settings, compatibility fixes, installs. That has improved, but it is still far
from the look and feel of Windows. For months now I have hardly used Microsoft software or
anything else that needs Windows; my work runs on my own tools and in the browser. The one
real blocker left is administering Linux. tuxbutler removes it: you tell it in plain language
what you need, it takes care of updates, packages, services and troubleshooting, and you get
to simply use Ubuntu.

## What it can do today

Ask in your own words, e.g. "Is my system up to date?", "Install GIMP" or "Why does my
printer service keep failing?". The agent picks from a fixed set of actions:

1. **Software:** search, install and remove apps (Flathub first, Snap Store as fallback,
   Ubuntu packages), install updates, clean up unused packages.
2. **Services:** show status and failed services, start, stop, restart, enable, disable
   (only services on an allowlist).
3. **Troubleshooting:** read the system log (filtered so personal data stays out), hardware
   and driver overview, disk usage, network status.
4. **System:** install drivers, clean caches, set time zone and host name, reboot.
5. **Your account (butler, new):** keyboard shortcuts, theme, mouse and touchpad, night light,
   dock, default apps, autostart, GNOME extensions and the config files of a few listed apps.
   Every change asks you first and can be undone. Your documents, browser, mail and keys stay
   off limits, always. That is a fixed boundary, not a setting.
6. **Extended approval (new):** a command outside the whitelist, only after a click and your
   password, run in a cage without access to homes, disks and firmware, with a backup of `/etc`
   before.
7. **Recipes (new):** shipped, step-by-step setups for a whole task (first one: recording a
   lesson with OBS). You start them yourself with `tuxbutler rezept`, see every step and every
   file first, and approve once with your password. No AI involved. See
   [docs/rezepte.md](docs/rezepte.md).

The agent answers in your language and explains what it did. It refuses anything that would
touch your files, other partitions or the boot setup.

## How it keeps your data safe

1. The agent runs as its own unprivileged user, without root.
2. Every admin action goes through a small broker with a fixed whitelist. The agent cannot run
   arbitrary commands.
3. Home directories stay locked for the agent (file permissions, systemd, AppArmor). These
   limits are enforced by the operating system, not by instructions to the AI.
4. Risky actions (reboot, drivers, removals that take other packages along) need your approval
   at the machine. The chat program asks "Allow this? [y/N]"; a "yes" typed as a chat message
   does not count.
5. Partitions, other operating systems, BIOS/UEFI, TPM and Secure Boot are never touched.
   Dual boot with Windows (including BitLocker) is supported.
6. Every action is written to an audit log (`tuxbutler log`), kept 30 days by default.

Full root access and "no access to your data" exclude each other. tuxbutler chooses the
second and widens what the agent may do step by step, action by action.

## Target system

Ubuntu 24.04 LTS (26.04 LTS planned). Sets up on an existing system; nothing is reinstalled.

## Installing the alpha

Needs Ubuntu 24.04, root and a Claude subscription for the agent. The setup shows what it will
change and asks before it starts. Full guide: [`docs/install.md`](docs/install.md).

```sh
rm -rf ~/tuxbutler && mkdir ~/tuxbutler \
  && wget -qO- https://gitlab.com/mymuc/tuxbutler/-/archive/main/tuxbutler-main.tar.gz \
   | tar xz -C ~/tuxbutler --strip-components=1 \
  && sudo bash ~/tuxbutler/dev/laptop-test.sh
```

Then reboot, sign the agent in once with `sudo tuxbutler-login` and start the chat with
`tuxbutler chat`.

## Updating

Run the same command again. The setup is safe to repeat: it replaces code and service files
and keeps the Claude sign-in. After that, restart `tuxbutler chat`; a reboot is not needed.

Built in, once releases are signed (until then both refuse, and the command above is the way):

```sh
sudo tuxbutler update            # install the latest signed release now
sudo tuxbutler autoupdate on     # check daily and install new releases by itself
```

`tuxbutler update --check` shows installed and latest version. The update only takes the
latest release of this repository, checks its signature against the release key installed on
your machine, runs the security tests afterwards and puts the old version back if they fail.
The agent can tell you about a new version and ask to install it; you approve it on this machine.

## Everyday use

1. `tuxbutler app` (or "tuxbutler" in the app menu) opens the desktop window: chat, approval
   buttons, undo, change log. The terminal chat stays as fallback.
2. `tuxbutler chat` talks to the agent in the terminal. `/new` starts a new conversation, `/exit`, `exit` or
   Ctrl-D quits, Ctrl-C stops the current answer.
3. `tuxbutler pending` lists actions waiting for approval; `tuxbutler approve <id>` or
   `tuxbutler deny <id>` decides one.
4. `tuxbutler log` shows the last actions, `tuxbutler retention 90` keeps the audit log
   90 days instead of 30.
5. `tuxbutler undo` reverts the last change in your account, `tuxbutler butler-log` lists them.
6. `tuxbutler rezept` lists the recipes; `tuxbutler rezept <name> --trockenlauf` shows what one
   would do without changing anything, `tuxbutler rezept <name>` runs it after one approval.
7. Copy and paste in the terminal: Ctrl+Shift+C and Ctrl+Shift+V.

## Uninstalling

```sh
sudo sh ~/tuxbutler/dev/uninstall.sh            # keeps the audit log
sudo sh ~/tuxbutler/dev/uninstall.sh --purge    # deletes the audit log too
```

Removes services, AppArmor profile, audit rules, the agent user and its Claude sign-in, and
restores the previous permissions of your home directory.

## Roadmap

1. **Test on real hardware:** desktop app, butler and extended approval.
2. Notifications without an open window, the interface in your language.
3. Snapshots and a rescue mode that runs without AI or network, Wi-Fi, VPN and printer
   actions, a proper installer, optional Matrix chat.

Details: [`docs/concept-butler.md`](docs/concept-butler.md) and the
[specification](docs/spec.md).

## Licence

tuxbutler is **source available**, not open source in the OSI sense. It is licensed under the
[PolyForm Noncommercial License 1.0.0](LICENSE).

1. Free for personal use, research, education, non-profit organisations and public institutions.
2. Commercial use of any kind, including commercial forks or embedding in a product or
   service, needs a separate licence from ISTARIUM.

## Contact

Commercial licences and all other enquiries: [istarium.eu](https://istarium.eu)

Copyright 2026 ISTARIUM
