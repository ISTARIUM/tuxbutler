# Installing tuxbutler (alpha)

Starting point: an installed, working Ubuntu 24.04 LTS desktop. Dual boot with Windows is fine;
the setup never touches partitions, the boot loader, TPM or Secure Boot.

> **Alpha.** Broker, isolation and terminal chat with the agent. You need a Claude subscription
> (Pro or Max) for the agent. Only install on a machine you can afford to reset.

## Quick start

In a terminal (Ctrl+Alt+T) in your normal account:

```sh
sudo apt update && sudo apt install -y wget
```

```sh
rm -rf ~/tuxbutler && mkdir ~/tuxbutler && wget -qO- https://gitlab.com/mymuc/tuxbutler/-/archive/main/tuxbutler-main.tar.gz | tar xz -C ~/tuxbutler --strip-components=1
```

```sh
sudo bash ~/tuxbutler/dev/laptop-test.sh
```

Reboot (logging out is often not enough), then once:

```sh
sudo tuxbutler-login
```

And chat:

```sh
tuxbutler chat
```

The details for each step follow below.

## 1. Requirements

1. Ubuntu **24.04 LTS** (other versions are refused). Check with `lsb_release -d`.
2. Your normal user account with `sudo` rights. Do not log in as root.
3. Internet access (packages from the Ubuntu archive, Claude Code from claude.ai).
4. A Claude subscription (Pro or Max) for the agent.
5. AppArmor enabled, which is the Ubuntu default. Check: `cat /sys/module/apparmor/parameters/enabled`
   prints `Y`.
6. System up to date, ideally: `sudo apt update && sudo apt upgrade`, then reboot.
7. If you have a Windows partition mounted on `/mnt`, unmount it first. The test run writes a
   probe file there and stops if `/mnt` is a mount point.

## 2. What the setup changes

1. Installs `auditd`, `apparmor-utils`, `python3-pytest` and `curl` if missing.
2. Creates the system user `tuxbutler` (no login, no root) and the group `tuxbutler-users`;
   your account joins that group.
3. Sets your home directory to mode `0700`, so only you can read it.
4. Installs the code to `/usr/lib/tuxbutler`, the commands `tuxbutler` and `tuxbutler-login`
   to `/usr/local/bin`, the services `tuxbutler-brokerd` and `tuxbutler-agentd` (with its chat
   socket), an AppArmor profile and auditd rules.
5. Installs Claude Code for the agent user with the official installer, into
   `/var/lib/tuxbutler/.local`. Your own account is not touched.
6. Remembers the previous state in `/var/lib/tuxbutler-dev`, so the uninstall can put it back.

## 3. Download

Open a terminal (Ctrl+Alt+T) in your normal account:

```sh
rm -rf ~/tuxbutler && mkdir ~/tuxbutler \
  && wget -qO- https://gitlab.com/mymuc/tuxbutler/-/archive/main/tuxbutler-main.tar.gz \
   | tar xz -C ~/tuxbutler --strip-components=1
```

With git instead: `git clone https://gitlab.com/mymuc/tuxbutler.git ~/tuxbutler`
(`sudo apt install git` first if needed).

## 4. Install

Recommended: install **and** run the security tests in one go. The script lists what it will
change and asks before it starts (`--yes` skips the question):

```sh
sudo bash ~/tuxbutler/dev/laptop-test.sh
```

At the end it prints `ALLE SICHERHEITSTESTS GRÜN.` (all security tests green) or the number of
failures. The full log is in `~/tuxbutler-m1-test.log`; please attach it to any bug report.

Install only, without tests (run from the repo directory):

```sh
cd ~/tuxbutler && sudo sh dev/vm-setup.sh
```

## 5. Reboot

Your account was added to the group `tuxbutler-users`. That only takes effect after you log
out and in again. On Ubuntu desktop logging out is often not enough (the terminal service
survives it with the old groups), so **reboot** to be sure. Until then `tuxbutler` cannot reach
the broker or the agent. Stopgap without reboot: `sg tuxbutler-users -c 'tuxbutler chat'`.

## 6. Sign the agent in to Claude

Once, with your Claude subscription:

```sh
sudo tuxbutler-login
```

It shows a link. Open it in the browser, sign in and confirm; if a code appears, paste it into
the terminal. The sign-in is stored for the agent user only (`/var/lib/tuxbutler/.claude`),
not in your account. Sign out again with `sudo tuxbutler-login --logout`.

## 7. Chat

```sh
tuxbutler chat
```

Type in plain language, e.g. "Is my system up to date?" or "Install GIMP". Grey lines show
what the agent does. `/new` starts a new conversation, `/exit` or Ctrl-D quits, Ctrl-C stops
the current answer. `tuxbutler chat --new` starts fresh; otherwise the last conversation goes on.

When an action needs your approval (reboot, drivers, removals that take other packages along),
the chat program itself asks **"Allow this? [y/N]"**. That question comes from the broker, not
from the agent; a "yes" typed as a chat message is not an approval.

## 8. Check that it runs

```sh
systemctl status tuxbutler-brokerd tuxbutler-agentd   # both "active (running)"
tuxbutler log                                         # last broker actions
tuxbutler retention                                   # how long the audit log is kept (30 days)
```

## 9. Everyday use

1. `tuxbutler chat` talks to the agent (step 7).
2. `tuxbutler pending` lists actions waiting for your approval, `tuxbutler approve <id>` /
   `tuxbutler deny <id>` decides one. Approvals only work locally at this machine.
3. `tuxbutler log [n]` shows the last `n` actions (default 20), `--json` for raw entries.
4. `tuxbutler retention 90` keeps the audit log 90 days instead of 30. Older day files are
   deleted automatically.
5. `tuxbutler rezept` lists the shipped recipes (ready-made setups, e.g. `obs-unterricht`);
   `tuxbutler rezept <name> --trockenlauf` shows the plan, `tuxbutler rezept <name>` runs it
   after one approval with your password. Details: [rezepte.md](rezepte.md).

## 10. Update

Download again (step 3), then run the install again (step 4). The setup is safe to repeat,
replaces the installed code and service files and keeps the Claude sign-in. Claude Code
updates itself.

Built-in update, **only once releases are signed** (the alpha ships without a release key, so
until then these commands refuse with "no release key" and the way above stays the way):

```sh
tuxbutler update --check          # installed and latest version, no root needed
sudo tuxbutler update             # install the latest signed release now
sudo tuxbutler autoupdate on      # daily, by itself; "off" switches it off, "status" shows it
```

What happens:

1. Source is fixed: the latest release of `gitlab.com/mymuc/tuxbutler`. Only a strictly newer
   version is installed, never an older one.
2. The download is checked against the release key in `/etc/tuxbutler/release-signers`. No
   key, no `ssh-keygen`, wrong signature: nothing is installed.
3. Before installing, the current version is backed up. After the install the services
   restart and the security tests of the new version run. If something fails, the old
   version is put back.
4. The result lands in the audit log (`tuxbutler log`) and is shown once the next time you
   open `tuxbutler chat` or the app.
5. Automatic updates are off until you switch them on. The timer runs daily anyway and does
   nothing while they are off. The agent can only tell you about a new version and ask to
   install it now (you approve on this machine); it can never switch automatic updates on or
   change where updates come from.

The chat ends when the services restart; open it again afterwards.

## 11. Uninstall

```sh
sudo sh ~/tuxbutler/dev/uninstall.sh            # keeps the audit log
sudo sh ~/tuxbutler/dev/uninstall.sh --purge    # deletes the audit log too
```

This removes services, update timer, AppArmor profile, auditd rules, release key and
autoupdate switch, user and group (including the agent's Claude Code and sign-in), and restores the previous mode of your home directory. Packages are
only removed if the setup installed them and nothing else depends on them.

## 12. Troubleshooting

1. **"Nur Ubuntu 24.04"**: wrong Ubuntu version; only 24.04 is supported in the alpha.
2. **"Per sudo aus deinem Benutzerkonto starten"**: run with `sudo` from your normal account,
   not from a root shell.
3. **"No access …"**: the message says which case it is. Usually the session predates the
   group change: reboot (step 5), or use `sg tuxbutler-users -c 'tuxbutler chat'` for now.
4. **"The agent is not signed in to Claude yet"**: run `sudo tuxbutler-login` (step 6).
5. **"Claude Code is not installed for the agent"**: the download during setup failed; check
   the internet connection and run the install again.
6. **Service not running**: `journalctl -u tuxbutler-brokerd -n 50` or
   `journalctl -u tuxbutler-agentd -n 50` shows why.
7. **Security tests red**: send the log `~/tuxbutler-m1-test.log` along with your report.
