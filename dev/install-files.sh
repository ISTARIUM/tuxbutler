#!/bin/sh
# Installs tuxbutler's files from a source tree: code, entry points, desktop file, systemd
# units, AppArmor profile, auditd rules, polkit action, release signers; loads them.
# One implementation for dev/vm-setup.sh and `tuxbutler update` (which runs the copy inside
# the new, signature-checked release). Never touches the agent home /var/lib/tuxbutler
# (Claude sign-in), the audit log, /etc/tuxbutler settings or anything of the owner.
# Run as root: sh dev/install-files.sh [<source tree>]   (default: current directory)
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
cd "${1:-.}"
[ -f src/tuxbutler/brokerd.py ] || { echo "not a tuxbutler source tree: $PWD" >&2; exit 1; }

install -d -m 0755 /usr/lib/tuxbutler /usr/lib/tuxbutler/bin
rm -rf /usr/lib/tuxbutler/tuxbutler
cp -r src/tuxbutler /usr/lib/tuxbutler/
find /usr/lib/tuxbutler -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root /usr/lib/tuxbutler
chmod -R go-w /usr/lib/tuxbutler
# Recipes (docs/rezepte.md) ship inside the package directory: root-owned, readable by all.
find /usr/lib/tuxbutler/tuxbutler/rezepte -type f -name '*.toml' -exec chmod 0644 {} +
install -m 0755 bin/tuxbutler-brokerd bin/tuxbutler bin/tuxbutler-agentd bin/tuxbutler-mcp \
    bin/tuxbutler-login bin/tuxbutler-app /usr/lib/tuxbutler/bin/
ln -sf /usr/lib/tuxbutler/bin/tuxbutler /usr/local/bin/tuxbutler
ln -sf /usr/lib/tuxbutler/bin/tuxbutler-login /usr/local/bin/tuxbutler-login
ln -sf /usr/lib/tuxbutler/bin/tuxbutler-app /usr/local/bin/tuxbutler-app
install -m 0644 packaging/desktop/eu.istarium.tuxbutler.desktop /usr/share/applications/
install -D -m 0644 packaging/icons/eu.istarium.tuxbutler.svg \
    /usr/share/icons/hicolor/scalable/apps/eu.istarium.tuxbutler.svg
gtk-update-icon-cache -q -t /usr/share/icons/hicolor 2>/dev/null || true

install -m 0644 packaging/systemd/tuxbutler-brokerd.service packaging/systemd/tuxbutler-agentd.service \
    packaging/systemd/tuxbutler-agentd.socket \
    packaging/systemd/tuxbutler-update.service packaging/systemd/tuxbutler-update-now.service \
    packaging/systemd/tuxbutler-update.timer \
    /etc/systemd/system/
install -m 0644 packaging/apparmor/tuxbutler-agent /etc/apparmor.d/tuxbutler-agent
apparmor_parser -r /etc/apparmor.d/tuxbutler-agent
install -m 0640 packaging/audit/tuxbutler.rules /etc/audit/rules.d/tuxbutler.rules
augenrules --load
# Password step of the elevated tier; polkitd picks new action files up by itself.
install -m 0644 packaging/polkit/eu.istarium.tuxbutler.elevated.policy /usr/share/polkit-1/actions/

# Release key for `tuxbutler update`. A shipped file without a key line never replaces an
# installed key (a release cannot switch updates off that way); a first install gets it anyway.
[ -d /etc/tuxbutler ] || install -d -m 0755 /etc/tuxbutler
if [ ! -e /etc/tuxbutler/release-signers ] \
    || grep -q '^[[:space:]]*[^#[:space:]]' packaging/release-signers; then
    install -o root -g root -m 0644 packaging/release-signers /etc/tuxbutler/release-signers
fi

systemctl daemon-reload
# Always on; it only acts once the owner runs `tuxbutler autoupdate on`.
systemctl enable --now tuxbutler-update.timer
