#!/bin/bash
# Removes everything that scripts/install.sh put on the machine, and the list
# of filters. Stopping the service removes its filters from the kernel.
set -u
# In French for a French session, else in English.
say() { case ${LC_ALL:-${LC_MESSAGES:-${LANG:-}}} in fr*) echo "$1" ;; *) echo "$2" ;; esac; }
[ "$(id -u)" = 0 ] || { say "uninstall : à lancer avec sudo." "uninstall: run it with sudo." >&2; exit 1; }
unit=/etc/systemd/system/netscoped.service

if [ -e "$unit" ]; then
    systemctl disable --now --quiet netscoped
    if systemctl is-active --quiet netscoped; then
        say "uninstall : le service ne s'arrête pas ; rien n'a été retiré." \
            "uninstall: the service does not stop; nothing was removed." >&2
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
say "NetScope est désinstallé." "NetScope is uninstalled."
