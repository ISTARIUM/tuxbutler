#!/bin/bash
# Test run (M1 broker + M2 agent) on an EXISTING Ubuntu 24.04 install (e.g. the Linux side of a dual boot):
# checks, dev/vm-setup.sh, security tests 1-4, log file in the owner's home.
# Touches no partition, boot entry, TPM or Secure Boot. Undo: sudo sh dev/uninstall.sh
# Run: sudo bash dev/laptop-test.sh   (add --yes to skip the question)
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Bitte mit sudo starten: sudo bash $0" >&2; exit 1; }
cd "$(dirname "$(readlink -f "$0")")/.."
OWNER="${SUDO_USER:-}"
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "Per sudo aus deinem Benutzerkonto starten" >&2; exit 1; }
. /etc/os-release
[ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || { echo "Nur Ubuntu 24.04" >&2; exit 1; }
# The tests write a probe into /mnt; never into a mounted (e.g. Windows) partition.
if mountpoint -q /mnt; then
    echo "/mnt ist ein Mountpoint (Windows-Partition?). Bitte erst aushängen." >&2; exit 1
fi
HOME_DIR="$(getent passwd "$OWNER" | cut -d: -f6)"
LOG="$HOME_DIR/tuxbutler-m1-test.log"

cat <<EOF
tuxbutler M1 Testlauf auf diesem System. Das passiert:
  1. Installiert auditd, apparmor-utils, python3-pytest (falls fehlend)
  2. Legt den Systembenutzer 'tuxbutler' und die Gruppe 'tuxbutler-users' an
  3. Setzt dein Home $HOME_DIR auf 0700 (nur du hast Zugriff)
  4. Installiert den Broker-Dienst, ein AppArmor-Profil, auditd-Regeln und eine polkit-Aktion (Passwort für "elevated")
  5. Installiert Claude Code für den Agenten und den Chat-Dienst
  6. Führt die Sicherheitstests 1-4 aus, Log: $LOG
Partitionen, Bootloader, TPM und Secure Boot bleiben unberührt.
Rückgängig: sudo sh dev/uninstall.sh
EOF
if [ "${1:-}" != --yes ]; then
    read -r -p "Weiter? [j/N] " a
    case "$a" in j|J|y|Y) ;; *) echo "Abgebrochen."; exit 1 ;; esac
fi

export PYTHONDONTWRITEBYTECODE=1
{
    echo "=== tuxbutler M1 test $(date -Is)"
    echo "source: $(git rev-parse --short HEAD 2>/dev/null || basename "$PWD")"
    echo "kernel: $(uname -r)   systemd: $(systemctl --version | head -1)"
    echo "apparmor: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" \
         "userns_restrict: $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
    echo "=== setup"
} >"$LOG"
chown "$OWNER": "$LOG"

if ! sh dev/vm-setup.sh 2>&1 | tee -a "$LOG"; then
    echo "SETUP FEHLGESCHLAGEN. Log: $LOG" | tee -a "$LOG"; exit 1
fi
echo "=== broker" >>"$LOG"
systemctl --no-pager status tuxbutler-brokerd.service 2>&1 | head -5 >>"$LOG" || true
echo "=== agent" >>"$LOG"
systemctl --no-pager status tuxbutler-agentd.service 2>&1 | head -5 >>"$LOG" || true
echo "claude: $(cd / && runuser -u tuxbutler -- env HOME=/var/lib/tuxbutler /var/lib/tuxbutler/.local/bin/claude --version 2>&1 || echo fehlt)" >>"$LOG"

echo "=== security tests" | tee -a "$LOG"
set +e
TUXBUTLER_SECURITY_TESTS=1 python3 -m pytest tests/security -v -rA -p no:cacheprovider 2>&1 | tee -a "$LOG"
rc=${PIPESTATUS[0]}
set -e

echo
if [ "$rc" -eq 0 ]; then
    echo "ALLE SICHERHEITSTESTS GRÜN." | tee -a "$LOG"
    echo "Weiter: neu starten (Abmelden reicht unter Ubuntu oft nicht), dann einmal 'sudo tuxbutler-login', dann 'tuxbutler chat'."
else
    echo "TESTS MIT FEHLERN (Code $rc). Bitte das Log schicken: $LOG" | tee -a "$LOG"
fi
echo "Aufräumen, wenn gewünscht: sudo sh dev/uninstall.sh"
exit "$rc"
