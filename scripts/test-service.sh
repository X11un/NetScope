#!/bin/bash
# Tries the real service in isolated virtual networks. Needs root.
# It never touches the cards of the machine: every command that changes a
# network runs in a network namespace created here, and deleted at the end.
set -u
cd "$(dirname "$0")/.." || exit 1
bin=${BIN:-target/release}
object=${OBJECT:-$(ls -t target/release/build/netscoped-*/out/filter.bpf.o 2>/dev/null | head -1)}
[ "$(id -u)" = 0 ] || { echo "Ce test demande root."; exit 1; }
[ -x "$bin/netscoped" ] && [ -f "$object" ] || { echo "Lancez d'abord : cargo build --release"; exit 1; }
work=$(mktemp -d /run/netscope-test.XXXXXX) || exit 1
chmod 755 "$work"
user=1000
# A copy that any user can run, even if the project is in a private directory.
install -m 755 "$bin/netscope" "$work/netscope" || exit 1

cleanup() {
    local pid
    for pid in "$work"/*.pid; do [ -f "$pid" ] && kill -KILL "$(cat "$pid")" 2>/dev/null; done
    for n in 1 2 3 4 5; do ip netns del "nst$n-in" 2>/dev/null; ip netns del "nst$n-out" 2>/dev/null; done
    mountpoint -q "$work/bpf" && umount "$work/bpf"
    rm -rf "${work:?}"
}
trap cleanup EXIT

check() { # check NAME COMMAND...
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then echo "ok      $name"; else echo "ÉCHEC   $name"; touch "$work/failed"; fi
}
not() { ! "$@"; }
refused() { # refused MESSAGE COMMAND... : it must fail, and for this reason
    local message=$1 output; shift
    output=$("$@" 2>&1) && return 1
    grep -q "$message" <<<"$output"
}
inside() { ip netns exec "nst$n-in" "$@"; }
outside() { ip netns exec "nst$n-out" "$@"; }
# From the outside to the inside, from a given address.
reaches() { outside ping -c 2 -i 0.2 -W 1 -I "$1" "$2"; }
client() { NETSCOPE_SOCKET="$work/$n.sock" setpriv --reuid=$user --clear-groups "$work/netscope" "$@"; }
stranger() { local user=65534; client "$@"; }
# Sends one raw request, as the interface does.
ask() { printf '%s\n' "$1" | setpriv --reuid=$user --clear-groups ncat -U "$work/$n.sock"; }
state() { ask '{"request":"status"}' | grep -q "$1"; }
confirm() {
    local id; id=$(ask '{"request":"status"}' | grep -o '"id":[0-9]*')
    ask "{\"request\":\"confirm\",$id}" | grep -q '"state":"confirmed"'
}
programs_list() { ask '{"request":"programs"}' | grep '^{"programs"'; }
xdp() { inside ip -d link show "$1" | grep -q "prog/xdp"; }

network() { # a machine (in) and another one (out), joined by a virtual cable
    ip netns add "nst$n-in" && ip netns add "nst$n-out" &&
    ip -n "nst$n-in" link add card0 type veth peer name peer0 netns "nst$n-out" &&
    ip -n "nst$n-in" addr add "10.99.$n.1/24" dev card0 &&
    ip -n "nst$n-out" addr add "10.99.$n.2/24" dev peer0 &&
    ip -n "nst$n-out" addr add "10.99.$n.3/24" dev peer0 &&
    ip -n "nst$n-in" link set card0 up && ip -n "nst$n-out" link set peer0 up && return
    # Without a network, "blocked" would be true for the wrong reason.
    check "création du réseau virtuel $n" false
    return 1
}
service() {
    ip netns exec "nst$n-in" "$bin/netscoped" --uid $user --socket "$work/$n.sock" 2>&1 &
    echo $! >"$work/$n.pid"
    for _ in $(seq 50); do [ -S "$work/$n.sock" ] && return; sleep 0.05; done
}

expiry() {
    local n=1 a=10.99.1; network || return; service
    check "au départ, tout passe" reaches $a.2 $a.1
    check "le service n'a que les capacités prévues" grep -q 'CapPrm:.000000c000001000' /proc/"$(cat "$work/1.pid")"/status
    check "bloquer une adresse" client bloquer $a.2 card0
    check "l'adresse est bloquée" not reaches $a.2 $a.1
    check "une autre adresse passe" reaches $a.3 $a.1
    check "les paquets sont comptés" state '"blocked_packets":[1-9]'
    check "mode natif sur veth" state '"mode":"native"'
    sleep 14
    check "sans confirmation, tout repasse après 15 s" reaches $a.2 $a.1
    check "l'annulation est indiquée" state not_confirmed
    check "plus rien dans le noyau" not xdp card0
}
confirmed() { # through a bridge, which has no native XDP, like eno1, and IPv6
    local n=2 a=fd99::; network || return
    ip -n nst2-in link add br0 type bridge && ip -n nst2-in link set card0 master br0
    ip -n nst2-in link set br0 up; ip -n nst2-in addr add ${a}1/64 dev br0 nodad
    ip -n nst2-out addr add ${a}2/64 dev peer0 nodad; service; sleep 1
    check "IPv6 : au départ, tout passe" reaches ${a}2 ${a}1
    check "IPv6 : bloquer" client bloquer ${a}2 br0
    check "mode générique sur un pont" state '"mode":"generic"'
    check "confirmer" confirm
    check "IPv6 : l'adresse est bloquée" not reaches ${a}2 ${a}1
    sleep 14
    check "confirmé, le filtre tient après 15 s" not reaches ${a}2 ${a}1
    check "commande de secours" client secours
    check "après le secours, tout repasse" reaches ${a}2 ${a}1
    check "plus rien dans le noyau (pont)" not xdp br0
}
frozen() {
    local n=3 a=10.99.3; network || return; service
    check "service figé : bloquer" client bloquer $a.2 card0
    kill -STOP "$(cat "$work/3.pid")"
    check "service figé : l'adresse est bloquée" not reaches $a.2 $a.1
    sleep 14
    check "service figé : le noyau annule seul le filtre" reaches $a.2 $a.1
    check "service figé : le secours donne la solution" refused "pkill -KILL" client secours
    kill -CONT "$(cat "$work/3.pid")"; sleep 0.3
    check "service réveillé : il retire le filtre" not xdp card0
}
refusals() {
    local n=4 a=10.99.4 before; network || return; service
    check "un autre utilisateur est refusé" refused "refuse les demandes" stranger bloquer $a.2 card0
    check "carte inconnue refusée" refused "carte réseau inconnue" client bloquer $a.2 rien0
    mkdir "$work/bpf" && mount -t bpf bpf "$work/bpf"
    bpftool prog load "$object" "$work/bpf/other" type xdp
    nsenter --net=/run/netns/nst4-in bpftool net attach xdp pinned "$work/bpf/other" dev card0
    before=$(inside ip -d link show card0 | grep -o 'prog/xdp id [0-9]*')
    check "XDP d'un autre logiciel : en place" test -n "$before"
    check "XDP d'un autre logiciel : NetScope refuse" refused "autre programme XDP" client bloquer $a.2 card0
    check "XDP d'un autre logiciel : intact" test "$before" = "$(inside ip -d link show card0 | grep -o 'prog/xdp id [0-9]*')"
    nsenter --net=/run/netns/nst4-in bpftool net detach xdp dev card0
    ip -n nst4-in link add link card0 name card0.5 type vlan id 5; ip -n nst4-out link add link peer0 name peer0.5 type vlan id 5
    ip -n nst4-in addr add 10.98.4.1/24 dev card0.5; ip -n nst4-out addr add 10.98.4.2/24 dev peer0.5
    ip -n nst4-in link set card0.5 up; ip -n nst4-out link set peer0.5 up
    check "VLAN : au départ, tout passe" reaches 10.98.4.2 10.98.4.1
    check "VLAN : bloquer" client bloquer 10.98.4.2 card0
    check "VLAN : l'adresse est bloquée" not reaches 10.98.4.2 10.98.4.1
    check "VLAN : secours" client secours
    check "service tué : bloquer" client bloquer $a.2 card0
    check "service tué : confirmer" confirm
    check "service tué : l'adresse est bloquée" not reaches $a.2 $a.1
    kill -KILL "$(cat "$work/4.pid")"; sleep 0.3
    check "service tué : tout repasse" reaches $a.2 $a.1
    check "service tué : plus rien dans le noyau" not xdp card0
}

# listed PORT SERVED RECEIVED SENT: this exact exchange is in the last list.
listed() {
    grep -q "\"port\":$1,\"protocol\":\"[a-z]*\",\"served\":$2,\"received\":$3,\"sent\":$4}" \
        "$work/programs.json"
}
send_udp() { # send_udp ADDRESS PORT TIMES: datagrams of 100 bytes
    inside bash -c 'exec 3>/dev/udp/$0/$1; for i in $(seq "$2"); do printf %0100d 0 >&3; done' "$@"
}
observing() { bpftool prog show | grep -q "name tcp_sent"; }
programs() {
    local n=5 a=10.99.5 b=fd99:5:: ; network || return; service
    ip -n nst5-in addr add ${b}1/64 dev card0 nodad; ip -n nst5-out addr add ${b}2/64 dev peer0 nodad
    ip -n nst5-in link set lo up
    outside ncat -l $a.2 7001 --recv-only >/dev/null & echo $! >"$work/5a.pid"
    outside ncat -u -l $a.2 7002 --recv-only >/dev/null & echo $! >"$work/5b.pid"
    outside ncat -u -l ${b}2 7003 --recv-only >/dev/null & echo $! >"$work/5c.pid"
    outside ncat -u -l $a.2 7004 --recv-only >/dev/null & echo $! >"$work/5d.pid"
    inside ncat -l 127.0.0.1 7005 --recv-only >/dev/null & echo $! >"$work/5e.pid"
    mkfifo "$work/pipe"; sleep 1
    inside ncat --send-only $a.2 7001 <"$work/pipe" & exec 9>"$work/pipe"; sleep 0.5
    check "programmes : rien n'est observé sans demande" not observing
    check "programmes : première demande" programs_list
    check "programmes : observation en cours" observing
    head -c 5000000 /dev/zero >&9
    send_udp $a.2 7002 10; send_udp ${b}2 7003 7; send_udp ::ffff:$a.2 7004 5
    head -c 3000 /dev/zero | inside ncat --send-only 127.0.0.1 7005
    sleep 0.5; programs_list >"$work/programs.json"
    check "TCP ouvert avant : envoi exact" listed 7001 false 0 5000000
    check "TCP ouvert avant : réception exacte" listed 7001 true 5000000 0
    check "UDP : envoi exact" listed 7002 false 0 1000
    check "UDP : réception exacte" listed 7002 true 1000 0
    check "UDP IPv6 : envoi exact" listed 7003 false 0 700
    check "UDP IPv6 : réception exacte" listed 7003 true 700 0
    check "UDP IPv4 par un socket IPv6 : compté une fois" listed 7004 false 0 500
    check "le nom du programme est donné" grep -q '"name":"ncat"' "$work/programs.json"
    check "la boucle locale est ignorée" not grep -q '"port":7005' "$work/programs.json"
    check "la liste est complète" grep -q '"complete":true' "$work/programs.json"
    exec 9>&-; sleep 11
    check "l'observation s'arrête seule" not observing
    [ -e "$work/failed" ] && cat "$work/programs.json"
}

# Independent networks, so at the same time.
for scenario in expiry confirmed frozen refusals programs; do $scenario >"$work/$scenario.log" 2>&1 & jobs+=($!); done
wait "${jobs[@]}"
for scenario in expiry confirmed frozen refusals programs; do cat "$work/$scenario.log"; done
if [ -e "$work/failed" ]; then echo "Au moins un essai a échoué."; exit 1; fi
echo "Tous les essais ont réussi."
