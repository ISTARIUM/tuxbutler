#!/bin/sh
# Removes the M1 dev install of dev/vm-setup.sh again, including test leftovers.
# The audit log stays (spec §9.7); --purge deletes it too.
# Packages are only removed if the setup installed them and nothing else goes with them.
# Run: sudo sh dev/uninstall.sh [--purge]
set -u

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
PURGE=0
[ "${1:-}" = --purge ] && PURGE=1
STATE=/var/lib/tuxbutler-dev

systemctl disable --now tuxbutler-update.timer tuxbutler-update.service tuxbutler-update-now.service \
    2>/dev/null
systemctl disable --now tuxbutler-agentd.service tuxbutler-agentd.socket tuxbutler-brokerd.service 2>/dev/null
rm -f /etc/systemd/system/tuxbutler-brokerd.service /etc/systemd/system/tuxbutler-agentd.service \
    /etc/systemd/system/tuxbutler-agentd.socket \
    /etc/systemd/system/tuxbutler-update.service /etc/systemd/system/tuxbutler-update-now.service \
    /etc/systemd/system/tuxbutler-update.timer
systemctl daemon-reload
# Self-update: release key, autoupdate switch, downloads and backup, last result.
rm -f /etc/tuxbutler/release-signers /etc/tuxbutler/autoupdate
rmdir /etc/tuxbutler 2>/dev/null
rm -rf /var/cache/tuxbutler /var/lib/tuxbutler-update

if [ -f /etc/apparmor.d/tuxbutler-agent ]; then
    apparmor_parser -R /etc/apparmor.d/tuxbutler-agent 2>/dev/null
    rm -f /etc/apparmor.d/tuxbutler-agent
fi
rm -f /usr/share/polkit-1/actions/eu.istarium.tuxbutler.elevated.policy
if [ -f /etc/audit/rules.d/tuxbutler.rules ]; then
    rm -f /etc/audit/rules.d/tuxbutler.rules
    command -v augenrules >/dev/null && augenrules --load
fi

if [ "$PURGE" -eq 1 ]; then
    for f in /var/log/tuxbutler/*.jsonl; do
        [ -e "$f" ] && chattr -a "$f" 2>/dev/null
    done
    rm -rf /var/log/tuxbutler
else
    echo "Audit log kept in /var/log/tuxbutler (delete with --purge)."
fi
rm -rf /run/tuxbutler /run/tuxbutler-test /var/lib/tuxbutler-broker
rm -f /usr/local/bin/tuxbutler /usr/local/bin/tuxbutler-login /usr/local/bin/tuxbutler-app
rm -f /usr/share/applications/eu.istarium.tuxbutler.desktop
rm -f /usr/share/icons/hicolor/scalable/apps/eu.istarium.tuxbutler.svg
rm -rf /usr/lib/tuxbutler

id tuxbutler >/dev/null 2>&1 && userdel tuxbutler
getent group tuxbutler >/dev/null && groupdel tuxbutler
getent group tuxbutler-users >/dev/null && groupdel tuxbutler-users
# The agent home holds Claude Code and its sign-in; both go.
rm -rf /var/lib/tuxbutler
rm -rf /home/.tuxbutler-probe-shared /mnt/.tuxbutler-probe-shared

if [ -f "$STATE/owner" ]; then
    HOME_DIR="$(getent passwd "$(cat "$STATE/owner")" | cut -d: -f6)"
    rm -f "$HOME_DIR/.tuxbutler-probe"
    [ -f "$STATE/home-mode" ] && chmod "$(cat "$STATE/home-mode")" "$HOME_DIR"
fi
if [ -s "$STATE/new-packages" ]; then
    # Only if apt would remove exactly these packages and nothing that depends on them.
    # shellcheck disable=SC2046
    PLAN="$(apt-get -s -q remove $(cat "$STATE/new-packages") | awk '/^Remv /{print $2}' | sort)"
    WANT="$(sort "$STATE/new-packages")"
    if [ "$PLAN" = "$WANT" ]; then
        # shellcheck disable=SC2046
        apt-get remove -y -q $(cat "$STATE/new-packages")
    else
        echo "Packages kept: removing them would also remove:" >&2
        echo "$PLAN" | grep -vxF "$WANT" >&2
    fi
fi
rm -rf "$STATE"

echo "tuxbutler dev install removed."
