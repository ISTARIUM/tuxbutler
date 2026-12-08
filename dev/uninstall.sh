#!/bin/sh
# Removes the M1 dev install of dev/vm-setup.sh again, including test leftovers.
# Packages are only removed if the setup installed them. Run: sudo sh dev/uninstall.sh
set -u

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
STATE=/var/lib/tuxbutler-dev

systemctl disable --now tuxbutler-agentd.service tuxbutler-brokerd.service 2>/dev/null
rm -f /etc/systemd/system/tuxbutler-brokerd.service /etc/systemd/system/tuxbutler-agentd.service
systemctl daemon-reload

if [ -f /etc/apparmor.d/tuxbutler-agent ]; then
    apparmor_parser -R /etc/apparmor.d/tuxbutler-agent 2>/dev/null
    rm -f /etc/apparmor.d/tuxbutler-agent
fi
if [ -f /etc/audit/rules.d/tuxbutler.rules ]; then
    rm -f /etc/audit/rules.d/tuxbutler.rules
    command -v augenrules >/dev/null && augenrules --load
fi

[ -f /var/log/tuxbutler/audit.jsonl ] && chattr -a /var/log/tuxbutler/audit.jsonl 2>/dev/null
rm -rf /var/log/tuxbutler /run/tuxbutler /run/tuxbutler-test
rm -f /usr/local/bin/tuxbutler
rm -rf /usr/lib/tuxbutler

id tuxbutler >/dev/null 2>&1 && userdel tuxbutler
getent group tuxbutler >/dev/null && groupdel tuxbutler
getent group tuxbutler-users >/dev/null && groupdel tuxbutler-users
rm -rf /var/lib/tuxbutler
rm -rf /home/.tuxbutler-probe-shared /mnt/.tuxbutler-probe-shared

if [ -f "$STATE/owner" ]; then
    HOME_DIR="$(getent passwd "$(cat "$STATE/owner")" | cut -d: -f6)"
    rm -f "$HOME_DIR/.tuxbutler-probe"
    [ -f "$STATE/home-mode" ] && chmod "$(cat "$STATE/home-mode")" "$HOME_DIR"
fi
if [ -s "$STATE/new-packages" ]; then
    # shellcheck disable=SC2046
    apt-get remove -y -q $(cat "$STATE/new-packages")
fi
rm -rf "$STATE"

echo "tuxbutler M1 dev install removed."
