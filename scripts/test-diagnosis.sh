#!/bin/bash
# Breaks a virtual connection at each place and checks what the diagnosis says.
# No root, and nothing of this machine is touched: all happens in new
# namespaces, which disappear with this script.
#     this machine (pc0) ── box ── Internet, with false 1.1.1.1 and 9.9.9.9
set -u
cd "$(dirname "$0")/.." || exit 1
if [ -z "${INSIDE:-}" ]; then
    test=$(cargo test -p netscope --no-run --message-format=json 2>/dev/null |
        grep -o '"executable":"[^"]*"' | tail -1 | cut -d'"' -f4)
    [ -x "$test" ] || { echo "La compilation a échoué."; exit 1; }
    INSIDE=1 TEST=$test exec unshare --user --map-root-user --net --mount --pid --fork --kill-child "$0"
fi

failed=0
mount -t tmpfs none /run && mount -t proc proc /proc || exit 1
set -e
ip netns add box; ip netns add internet
ip link add pc0 type veth peer name lan netns box
ip -n box link add wan type veth peer name wan netns internet
ip link set lo up; ip link set pc0 up; ip addr add 10.0.0.2/24 dev pc0; ip route add default via 10.0.0.1
ip -n box link set lan up; ip -n box link set wan up
ip -n box addr add 10.0.0.1/24 dev lan; ip -n box addr add 10.9.9.1/24 dev wan
ip -n box route add default via 10.9.9.2
ip -n internet link set lo up; ip -n internet link set wan up; ip -n internet addr add 10.9.9.2/24 dev wan
ip -n internet addr add 1.1.1.1/32 dev lo; ip -n internet addr add 9.9.9.9/32 dev lo
ip -n internet route add 10.0.0.0/24 via 10.9.9.1
ip netns exec box sysctl -qw net.ipv4.ip_forward=1
echo "nameserver 10.0.0.1" >/run/resolv.conf
mount --bind /run/resolv.conf "$(realpath /etc/resolv.conf 2>/dev/null)" 2>/dev/null ||
    mount --bind /run/resolv.conf /etc/resolv.conf
set +e
# Answers "no such name" to every question, or fails if /run/broken exists.
ip netns exec box python3 -c '
import os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.0.0.1", 53))
while True:
    q, who = s.recvfrom(512)
    s.sendto(q[:2] + (b"\x81\x82" if os.path.exists("/run/broken") else b"\x81\x83") + q[4:], who)
' &
sleep 1

expect() { # expect NAME TEXT...: each text must be in the diagnosis
    local name=$1 output text; shift
    output=$("$TEST" --ignored --nocapture print_the_diagnosis 2>&1)
    for text in "$@"; do
        grep -qF -- "$text" <<<"$output" && continue
        echo "ÉCHEC   $name : « $text » absent de :"; echo "$output"; failed=1
        return
    done
    echo "ok      $name"
}
in_box() { ip netns exec box "$@"; }

ip netns exec internet python3 -c '
import socket
s = socket.create_server(("", 443))
while True: s.accept()[0].close()
' &
sleep 0.5
# New namespaces refuse pings to users, as some systems do.
expect "ping interdit aux utilisateurs" "Votre connexion marche" "présente"
sysctl -qw net.ipv4.ping_group_range="0 0"
expect "tout marche" "Votre connexion marche" "Good Passerelle 10.0.0.1 répond" "Good DNS 10.0.0.1 répond"
in_box sysctl -qw net.ipv4.icmp_echo_ignore_all=1
expect "la box ignore les pings : pas une panne" "Votre connexion marche" "ignore les pings"
ip -n internet link set wan down
expect "la box ignore les pings et Internet est coupé" "après la passerelle" "présente"
in_box sysctl -qw net.ipv4.icmp_echo_ignore_all=0
expect "Internet coupé" "après la passerelle" "Good Passerelle 10.0.0.1 répond" "bloque peut-être"
ip -n internet link set wan up; ip -n internet route add 10.0.0.0/24 via 10.9.9.1; sleep 0.5
touch /run/broken
expect "le DNS échoue" "Panne : le DNS" "Good Internet" "code 2"
rm /run/broken
echo "nameserver 10.0.0.77" >/run/resolv.conf
expect "le DNS est muet" "Panne : le DNS" "10.0.0.77 ne répond pas"
echo "nameserver 10.0.0.1" >>/run/resolv.conf
expect "le second serveur DNS prend le relais" "Votre connexion marche" "Failure DNS 10.0.0.77" "Good DNS 10.0.0.1"
ip addr add fd00::2/64 dev pc0 nodad; ip route add default via fd00::1
expect "IPv6 en panne, IPv4 marche" "mais pas en IPv6" "Failure Internet IPv6"
ip -6 route del default
ip -n box addr flush dev lan
expect "la box vient de disparaître : le noyau ne le sait pas encore" "Impossible de dire"
ip neigh flush dev pc0
expect "la box a disparu" "Panne : la passerelle"
ip -n box link set lan down
expect "câble débranché" "Panne : la carte" "sans signal"
ip -n box link set lan up; ip route del default
expect "pas de route" "aucune route"
exit $failed
