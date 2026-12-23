#!/bin/bash
# Installs NetScope, or updates it. To run with sudo, after "cargo build
# --release". scripts/uninstall.sh removes everything.
set -eu
cd "$(dirname "$0")/.."
stop() { echo "install : $1" >&2; exit 1; }

[ "$(id -u)" = 0 ] || stop "à lancer avec sudo."
user=${SUDO_UID:-}
# From a root shell, sudo does not tell who the user is.
[ $# = 0 ] || user=$(id -u -- "$1" 2>/dev/null) || stop "utilisateur inconnu : $1"
[[ $user =~ ^[0-9]+$ ]] || stop "précisez qui commandera NetScope : scripts/install.sh UTILISATEUR"
for name in netscope netscoped; do
    [ -x "target/release/$name" ] || stop "lancez d'abord, sans sudo : cargo build --release"
done
unit=/etc/systemd/system/netscoped.service
if ! systemctl is-active --quiet netscoped && pgrep -x netscoped >/dev/null; then
    stop "un service lancé à la main tourne encore : arrêtez-le (Ctrl-C), puis recommencez."
fi

# "install" replaces the file: a program that runs keeps the old one.
install -m 755 target/release/netscope target/release/netscoped /usr/local/bin/
sed "s/@UID@/$user/" systemd/netscoped.service >"$unit.new"
chmod 644 "$unit.new"
mv "$unit.new" "$unit"
if command -v restorecon >/dev/null; then
    restorecon "$unit" /usr/local/bin/netscope /usr/local/bin/netscoped
fi
systemctl daemon-reload
systemctl reset-failed netscoped 2>/dev/null || true
systemctl enable --quiet netscoped
systemctl restart netscoped
for _ in $(seq 30); do
    [ -S /run/netscope/netscoped.sock ] && break
    sleep 0.1
done
if [ ! -S /run/netscope/netscoped.sock ] || ! systemctl is-active --quiet netscoped; then
    journalctl -u netscoped -n 20 --no-pager >&2 || true
    stop "le service ne démarre pas (journal ci-dessus). Pour tout retirer : sudo scripts/uninstall.sh"
fi
echo "NetScope est installé. Aucun filtre n'est actif."
echo "  netscope                      l'écran, sans sudo"
echo "  netscope secours              désactive tous les filtres"
echo "  sudo scripts/uninstall.sh     retire tout"
