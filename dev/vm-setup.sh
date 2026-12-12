#!/bin/sh
# Developer setup (M1 broker + M2 agent) on a DISPOSABLE Ubuntu 24.04 VM. Not the installer (that is M3).
# Run from the repo root via sudo from the owner account: sudo sh dev/vm-setup.sh
# Undo: sudo sh dev/uninstall.sh. On an existing install use dev/laptop-test.sh instead.
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
[ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || { echo "Ubuntu 24.04 only" >&2; exit 1; }
OWNER="${SUDO_USER:-}"
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "run via sudo from the owner account" >&2; exit 1; }
[ -f src/tuxbutler/brokerd.py ] || { echo "run from the repo root" >&2; exit 1; }

# Remember what we change on the owner's system, so dev/uninstall.sh can put it back.
STATE=/var/lib/tuxbutler-dev
HOME_DIR="$(getent passwd "$OWNER" | cut -d: -f6)"
install -d -m 0700 "$STATE"
[ -f "$STATE/owner" ] || echo "$OWNER" >"$STATE/owner"
[ -f "$STATE/home-mode" ] || stat -c %a "$HOME_DIR" >"$STATE/home-mode"
PKGS="auditd apparmor-utils python3-pytest curl"
# Desktop app (GTK 4/libadwaita): only on a machine with a desktop. Ubuntu desktop ships most
# of it; a server VM gets no GUI stack, there `tuxbutler chat` stays the front end.
if dpkg-query -W -f='${Status}' gnome-shell 2>/dev/null | grep -q "install ok installed"; then
    PKGS="$PKGS python3-gi gir1.2-gtk-4.0 gir1.2-adw-1"
fi
if [ ! -f "$STATE/new-packages" ]; then
    for p in $PKGS; do
        dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || echo "$p"
    done >"$STATE/new-packages"
fi

apt-get update -q || echo "apt-get update had errors, continuing" >&2
apt-get install -y -q $PKGS

getent group tuxbutler-users >/dev/null || groupadd --system tuxbutler-users
id tuxbutler >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/tuxbutler \
    --shell /usr/sbin/nologin tuxbutler
install -d -o tuxbutler -g tuxbutler -m 0700 /var/lib/tuxbutler
usermod -aG tuxbutler-users "$OWNER"
chmod 0700 "$HOME_DIR"

install -d -m 0755 /usr/lib/tuxbutler /usr/lib/tuxbutler/bin
rm -rf /usr/lib/tuxbutler/tuxbutler
cp -r src/tuxbutler /usr/lib/tuxbutler/
find /usr/lib/tuxbutler -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root /usr/lib/tuxbutler
chmod -R go-w /usr/lib/tuxbutler
install -m 0755 bin/tuxbutler-brokerd bin/tuxbutler bin/tuxbutler-agentd bin/tuxbutler-mcp \
    bin/tuxbutler-login bin/tuxbutler-app /usr/lib/tuxbutler/bin/
ln -sf /usr/lib/tuxbutler/bin/tuxbutler /usr/local/bin/tuxbutler
ln -sf /usr/lib/tuxbutler/bin/tuxbutler-login /usr/local/bin/tuxbutler-login
ln -sf /usr/lib/tuxbutler/bin/tuxbutler-app /usr/local/bin/tuxbutler-app
install -m 0644 packaging/desktop/eu.istarium.tuxbutler.desktop /usr/share/applications/

# Claude Code for the agent user (official installer, lands in /var/lib/tuxbutler/.local).
if [ ! -x /var/lib/tuxbutler/.local/bin/claude ]; then
    echo "Installing Claude Code for the agent user ..."
    (cd /var/lib/tuxbutler && runuser -u tuxbutler -- env -i HOME=/var/lib/tuxbutler \
        PATH=/usr/bin:/bin bash -c 'curl -fsSL https://claude.ai/install.sh | bash') \
        || echo "WARNING: Claude Code install failed; chat will not work until setup is rerun." >&2
fi

install -m 0644 packaging/systemd/tuxbutler-brokerd.service packaging/systemd/tuxbutler-agentd.service \
    packaging/systemd/tuxbutler-agentd.socket \
    /etc/systemd/system/
install -m 0644 packaging/apparmor/tuxbutler-agent /etc/apparmor.d/tuxbutler-agent
apparmor_parser -r /etc/apparmor.d/tuxbutler-agent
install -m 0640 packaging/audit/tuxbutler.rules /etc/audit/rules.d/tuxbutler.rules
augenrules --load
# Password step of the elevated tier; polkitd picks new action files up by itself.
install -m 0644 packaging/polkit/eu.istarium.tuxbutler.elevated.policy /usr/share/polkit-1/actions/

systemctl daemon-reload
systemctl enable tuxbutler-brokerd.service tuxbutler-agentd.socket tuxbutler-agentd.service
systemctl restart tuxbutler-brokerd.service
systemctl restart tuxbutler-agentd.socket tuxbutler-agentd.service

echo "Setup done. Reboot (group tuxbutler-users), then:"
echo "  sudo tuxbutler-login     # once: sign the agent in to Claude"
echo "  tuxbutler chat          # or the app: tuxbutler-app (\"tuxbutler\" in the app grid)"
