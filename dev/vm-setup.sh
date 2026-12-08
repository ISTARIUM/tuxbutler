#!/bin/sh
# M1 developer setup on a DISPOSABLE Ubuntu 24.04 VM. Not the installer (that is M3).
# Run from the repo root via sudo from the owner account: sudo sh dev/vm-setup.sh
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
[ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || { echo "Ubuntu 24.04 only" >&2; exit 1; }
OWNER="${SUDO_USER:-}"
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "run via sudo from the owner account" >&2; exit 1; }
[ -f src/tuxbutler/brokerd.py ] || { echo "run from the repo root" >&2; exit 1; }

apt-get install -y -q auditd apparmor-utils python3-pytest

getent group tuxbutler-users >/dev/null || groupadd --system tuxbutler-users
id tuxbutler >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/tuxbutler \
    --shell /usr/sbin/nologin tuxbutler
install -d -o tuxbutler -g tuxbutler -m 0700 /var/lib/tuxbutler
usermod -aG tuxbutler-users "$OWNER"
chmod 0700 "$(getent passwd "$OWNER" | cut -d: -f6)"

install -d -m 0755 /usr/lib/tuxbutler /usr/lib/tuxbutler/bin
rm -rf /usr/lib/tuxbutler/tuxbutler
cp -r src/tuxbutler /usr/lib/tuxbutler/
find /usr/lib/tuxbutler -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root /usr/lib/tuxbutler
chmod -R go-w /usr/lib/tuxbutler
install -m 0755 bin/tuxbutler-brokerd bin/tuxbutler /usr/lib/tuxbutler/bin/
ln -sf /usr/lib/tuxbutler/bin/tuxbutler /usr/local/bin/tuxbutler

install -m 0644 packaging/systemd/tuxbutler-brokerd.service packaging/systemd/tuxbutler-agentd.service \
    /etc/systemd/system/
install -m 0644 packaging/apparmor/tuxbutler-agent /etc/apparmor.d/tuxbutler-agent
apparmor_parser -r /etc/apparmor.d/tuxbutler-agent
install -m 0640 packaging/audit/tuxbutler.rules /etc/audit/rules.d/tuxbutler.rules
augenrules --load

systemctl daemon-reload
systemctl enable tuxbutler-brokerd.service
systemctl restart tuxbutler-brokerd.service

echo "M1 setup done. Log out and in again (group tuxbutler-users), then:"
echo "  sudo TUXBUTLER_SECURITY_TESTS=1 python3 -m pytest tests/security -v"
