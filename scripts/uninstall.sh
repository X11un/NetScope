#!/bin/bash
# Removes everything that scripts/install.sh put on the machine, and the list
# of filters. Stopping the service removes its filters from the kernel.
set -u
[ "$(id -u)" = 0 ] || { echo "uninstall : à lancer avec sudo." >&2; exit 1; }
unit=/etc/systemd/system/netscoped.service

if [ -e "$unit" ]; then
    systemctl disable --now --quiet netscoped
    if systemctl is-active --quiet netscoped; then
        echo "uninstall : le service ne s'arrête pas ; rien n'a été retiré." >&2
        exit 1
    fi
    rm -f "$unit"
    systemctl daemon-reload
    systemctl reset-failed netscoped 2>/dev/null
fi
rm -f /usr/local/bin/netscope /usr/local/bin/netscoped
# With DynamicUser, systemd keeps the directory in "private" behind a link.
rm -rf /var/lib/private/netscope
rm -rf /var/lib/netscope
echo "NetScope est désinstallé."
