#!/bin/bash
# Tries the real service in isolated virtual networks. Needs root.
# It never touches the cards of the machine: every command that changes a
# network runs in a network namespace created here, and deleted at the end.
set -u
cd "$(dirname "$0")/.." || exit 1
bin=${BIN:-target/release}
object=${OBJECT:-$(ls -t target/release/build/netscoped-*/out/traffic.bpf.o 2>/dev/null | head -1)}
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
    for n in 1 2 3 4 5 6 7 8 9; do
        for pid in $(ip netns pids "nst$n-in" 2>/dev/null; ip netns pids "nst$n-out" 2>/dev/null); do
            kill -KILL "$pid" 2>/dev/null
        done
        ip netns del "nst$n-in" 2>/dev/null; ip netns del "nst$n-out" 2>/dev/null
    done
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
rescue() { NETSCOPE_SOCKET="$work/$n.sock" setpriv --reuid=$user --clear-groups "$work/netscope" secours; }
# Sends one raw request, as the interface does. Shows the answer.
ask() {
    local answer
    answer=$(printf '%s\n' "$1" | setpriv --reuid=$user --clear-groups ncat -U "$work/$n.sock")
    echo "$answer"
    [[ $answer == '{"status"'* || $answer == '{"programs"'* ]]
}
stranger() { local user=65534; "$@"; }
# block DIRECTION CARD NETWORK PROTOCOL PORT, "" for any
block() {
    local rule="\"direction\":\"$1\",\"card\":\"$2\"" field
    field=${3:+\"$3\"}; rule+=",\"network\":${field:-null}"
    field=${4:+\"$4\"}; rule+=",\"protocol\":${field:-null},\"port\":${5:-null}"
    ask "{\"request\":\"add\",\"rule\":{\"traffic\":{$rule}}}"
}
block_program() { ask "{\"request\":\"add\",\"rule\":{\"program\":{\"path\":\"$1\"}}}"; }
act() { ask "{\"request\":\"$1\",\"id\":$2}"; } # act confirm|enable|disable|delete ID
state() { ask '{"request":"status"}' | grep -q "$1"; }
programs_list() { ask '{"request":"programs"}'; }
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
    # "ip netns exec" gives a new /sys, without the list of security modules.
    ip netns exec "nst$n-in" sh -c 'mount -t securityfs none /sys/kernel/security; exec "$@"' sh \
        "$bin/netscoped" --uid $user --socket "$work/$n.sock" 2>&1 &
    echo $! >"$work/$n.pid"
    for _ in $(seq 50); do [ -S "$work/$n.sock" ] && return; sleep 0.05; done
}

expiry() {
    local n=1 a=10.99.1; network || return; service
    check "au départ, tout passe" reaches $a.2 $a.1
    check "le service n'a que les capacités prévues" grep -q 'CapPrm:.000000c000001000' /proc/"$(cat "$work/1.pid")"/status
    check "bloquer une adresse" block in card0 $a.2
    check "l'adresse est bloquée" not reaches $a.2 $a.1
    check "une autre adresse passe" reaches $a.3 $a.1
    check "les paquets sont comptés" state '"blocked":[1-9]'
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
    check "IPv6 : bloquer" block in br0 ${a}2
    check "mode générique sur un pont" state '"mode":"generic"'
    check "confirmer" act confirm 1
    check "IPv6 : l'adresse est bloquée" not reaches ${a}2 ${a}1
    sleep 14
    check "confirmé, le filtre tient après 15 s" not reaches ${a}2 ${a}1
    check "commande de secours" rescue
    check "après le secours, tout repasse" reaches ${a}2 ${a}1
    check "plus rien dans le noyau (pont)" not xdp br0
    check "un filtre désactivé se réactive" act enable 1
    check "réactivé, il bloque" not reaches ${a}2 ${a}1
}
frozen() {
    local n=3 a=10.99.3; network || return; service
    check "service figé : bloquer" block in card0 $a.2
    kill -STOP "$(cat "$work/3.pid")"
    check "service figé : l'adresse est bloquée" not reaches $a.2 $a.1
    sleep 14
    check "service figé : le noyau annule seul le filtre" reaches $a.2 $a.1
    check "service figé : le secours donne la solution" refused "pkill -KILL" rescue
    kill -CONT "$(cat "$work/3.pid")"; sleep 0.3
    check "service réveillé : il retire le filtre" not xdp card0
}
refusals() {
    local n=4 a=10.99.4 before; network || return; service
    check "un autre utilisateur est refusé" refused not_allowed stranger block in card0 $a.2
    check "carte inconnue refusée" refused unknown_card block in rien0 $a.2
    mkdir "$work/bpf" && mount -t bpf bpf "$work/bpf"
    bpftool prog loadall "$object" "$work/bpf/other"
    nsenter --net=/run/netns/nst4-in bpftool net attach xdp pinned "$work/bpf/other/arriving" dev card0
    before=$(inside ip -d link show card0 | grep -o 'prog/xdp id [0-9]*')
    check "XDP d'un autre logiciel : en place" test -n "$before"
    check "XDP d'un autre logiciel : NetScope refuse" refused card_in_use block in card0 $a.2
    check "XDP d'un autre logiciel : intact" test "$before" = "$(inside ip -d link show card0 | grep -o 'prog/xdp id [0-9]*')"
    nsenter --net=/run/netns/nst4-in bpftool net detach xdp dev card0
    ip -n nst4-in link add link card0 name card0.5 type vlan id 5; ip -n nst4-out link add link peer0 name peer0.5 type vlan id 5
    ip -n nst4-in addr add 10.98.4.1/24 dev card0.5; ip -n nst4-out addr add 10.98.4.2/24 dev peer0.5
    ip -n nst4-in link set card0.5 up; ip -n nst4-out link set peer0.5 up
    check "VLAN : au départ, tout passe" reaches 10.98.4.2 10.98.4.1
    check "VLAN : bloquer" block in card0 10.98.4.2
    check "VLAN : l'adresse est bloquée" not reaches 10.98.4.2 10.98.4.1
    check "VLAN : secours" rescue
    check "service tué : bloquer" block in card0 $a.2
    check "service tué : confirmer" act confirm 4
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
    check "le fichier du programme est donné" grep -q "\"path\":\"$(type -P ncat)\"" "$work/programs.json"
    check "la boucle locale est ignorée" not grep -q '"port":7005' "$work/programs.json"
    check "la liste est complète" grep -q '"complete":true' "$work/programs.json"
    exec 9>&-; sleep 11
    check "l'observation s'arrête seule" not observing
    touch "$work/programs.done"
    [ -e "$work/failed" ] && cat "$work/programs.json"
}

connects() { # connects FROM ADDRESS PORT [ncat options]: FROM is inside or outside
    local from=$1 address=$2 port=$3; shift 3
    "$from" ncat -z -w 1 "$@" "$address" "$port"
}
egress() { inside bpftool net show dev card0 | grep -q "tcx/egress.*$1"; }
ports() { # protocols, ports, networks, what leaves, and several filters at once
    local n=6 a=10.99.6 port; network || return; service
    for port in 8001 8002; do inside ncat -lk $a.1 $port >/dev/null & done
    for port in 9001 9002; do outside ncat -lk $a.2 $port >/dev/null & done
    sleep 0.5
    check "ports : au départ, tout passe" eval "connects outside $a.1 8001 && connects outside $a.1 8002 && connects inside $a.2 9001 && connects inside $a.2 9002"
    # Numbers 1 to 4. A small network inside a larger one keeps both rules.
    check "bloquer un port et un réseau" block in card0 $a.0/24 tcp 8001
    check "bloquer le ping d'une adresse" block in card0 $a.3 ping
    check "port bloqué" not connects outside $a.1 8001
    check "port bloqué, depuis l'adresse qui a aussi son filtre" not connects outside $a.1 8001 -s $a.3
    check "autre port libre" connects outside $a.1 8002
    check "ping bloqué" not reaches $a.3 $a.1
    check "ping bloqué : TCP passe" connects outside $a.1 8002 -s $a.3
    check "autre adresse : le ping passe" reaches $a.2 $a.1
    check "la même règle deux fois est refusée" refused already_listed block in card0 $a.3 ping
    check "sortie : bloquer un port" block out card0 $a.2 tcp 9001
    check "sortie : port bloqué" not connects inside $a.2 9001
    check "sortie : autre port libre" connects inside $a.2 9002
    check "sortie : l'arrivée sur le même port passe" reaches $a.2 $a.1
    check "désactiver un filtre" act disable 1
    check "filtre désactivé : le port répond" connects outside $a.1 8001
    check "les autres filtres restent" not reaches $a.3 $a.1
    check "ajouter garde les compteurs" eval "block in card0 192.0.2.0/24 udp 53 | grep -q '\"ping\".*\"blocked\":[1-9]'"
    check "sortie : retirer le seul filtre" act delete 3
    check "sortie : plus rien dans le noyau" not egress leaving
    # The tcx program of another software stays, before and after ours.
    mkdir "$work/bpf6" && mount -t bpf bpf "$work/bpf6"
    bpftool prog loadall "$object" "$work/bpf6/other"
    nsenter --net=/run/netns/nst6-in bpftool net attach tcx_egress pinned "$work/bpf6/other/leaving" dev card0
    check "tcx d'un autre logiciel : en place" egress leaving
    check "tcx d'un autre logiciel : bloquer aussi" block out card0 $a.2 tcp 9001
    check "tcx d'un autre logiciel : les deux" test "$(inside bpftool net show dev card0 | grep -c 'tcx/egress')" = 2
    check "tcx d'un autre logiciel : le filtre agit" not connects inside $a.2 9001
    check "secours" rescue
    check "tcx d'un autre logiciel : intact" test "$(inside bpftool net show dev card0 | grep -c 'tcx/egress')" = 1
    check "après le secours, tout passe" eval "connects outside $a.1 8001 && connects inside $a.2 9001 && reaches $a.3 $a.1"
    nsenter --net=/run/netns/nst6-in bpftool net detach tcx_egress dev card0
    umount "$work/bpf6"
    check "carte non Ethernet refusée" refused unsupported_card block in lo "" tcp 1
    ip -n nst6-in link add dummy0 type dummy; ip -n nst6-in link set dummy0 up
    check "carte retirée : bloquer" block in dummy0 $a.9
    ip -n nst6-in link del dummy0
    check "carte retirée : c'est indiqué" state '"lost"'
}
# The hooks see the whole machine: these scenarios use their own copy of a
# program, which nothing else runs.
hooks() { bpftool prog show | grep -q "name deny_send"; }
denied() {
    local n=7 a=10.99.7 b=fd99:7:: file=$work/denied before; network || return; service
    ip -n nst7-in link set lo up
    ip -n nst7-in addr add ${b}1/64 dev card0 nodad; ip -n nst7-out addr add ${b}2/64 dev peer0 nodad
    install -m 755 "$(type -P ncat)" "$file"
    outside ncat -l $a.2 7101 --recv-only >"$work/received" &
    outside ncat -lk $a.2 7102 >/dev/null & outside ncat -lk ${b}2 7103 >/dev/null &
    inside ncat -lk 127.0.0.1 7104 >/dev/null &
    mkfifo "$work/pipe7"; sleep 1
    inside "$file" --send-only $a.2 7101 <"$work/pipe7" & exec 8>"$work/pipe7"
    head -c 1000 /dev/zero >&8; sleep 0.5
    check "programme : au départ, tout passe" test "$(wc -c <"$work/received")" = 1000
    # As an update does: another file at the same path.
    install -m 755 "$(type -P ncat)" "$file.new" && mv "$file.new" "$file"
    check "programme : bloquer" block_program "$file"
    head -c 1000 /dev/zero >&8; sleep 0.5
    check "programme : connexion déjà ouverte coupée, malgré la mise à jour" test "$(wc -c <"$work/received")" = 1000
    check "programme : nouvelle connexion refusée" not inside "$file" -z -w 1 $a.2 7102
    check "programme : IPv6 refusé" not inside "$file" -z -w 1 ${b}2 7103
    check "programme : UDP refusé" not eval "echo x | inside $file -u --send-only $a.2 7102"
    check "programme : la boucle locale passe" inside "$file" -z -w 1 127.0.0.1 7104
    check "programme : les autres passent" connects inside $a.2 7102
    check "programme : tentatives comptées" state '"blocked":[1-9]'
    exec 8>&-; sleep 14.5
    check "programme : annulé après 15 s" inside "$file" -z -w 1 $a.2 7102
    check "programme : l'annulation est indiquée" state not_confirmed
}
denied_frozen() {
    local n=8 a=10.99.8 file=$work/denied8; network || return; service
    install -m 755 "$(type -P ncat)" "$file"
    outside ncat -lk $a.2 7102 >/dev/null & sleep 0.5
    check "programme, service figé : bloquer" block_program "$file"
    kill -STOP "$(cat "$work/8.pid")"
    check "programme, service figé : bloqué" not inside "$file" -z -w 1 $a.2 7102
    sleep 15
    check "programme, service figé : le noyau annule seul" inside "$file" -z -w 1 $a.2 7102
    kill -KILL "$(cat "$work/8.pid")"
}

# What a program can do so that its traffic is not seen.
seen() { # seen NAME PATTERN: one exact exchange in the last list
    check "caché : $1" grep -q "$2" "$work/hidden.json"
}
hidden() {
    local n=9 a=10.99.9 port method file=$work/hidden9; network || return
    # After the scenario that checks that nothing is observed.
    while [ ! -e "$work/programs.done" ]; do sleep 0.2; done
    inside sh -c 'echo "0 2147483647" >/proc/sys/net/ipv4/ping_group_range'; service
    for port in 7201 7202 7203 7204 7206 7207; do outside ncat -lk $a.2 $port --recv-only >/dev/null & done
    sleep 0.7; programs_list >/dev/null
    port=7201
    for method in faux-nom efface io_uring sendfile rafale mptcp ktls ping brut trame; do
        install -m 755 "$bin/hidden" "$work/h-$method"
        check "caché : $method envoie" inside "$work/h-$method" $method $a.2 $port
        port=$((port + 1))
    done
    sleep 0.3; programs_list >"$work/hidden.json"
    local all='"served":false,"received":0,"sent":100000}'
    seen "faux nom, le vrai fichier est donné" "\"name\":\"firefox\",\"executable\":\"h-faux-nom\",\"address\":\"$a.2\",\"port\":7201,\"protocol\":\"tcp\",$all"
    seen "fichier effacé" "\"port\":7202,\"protocol\":\"tcp\",$all"
    seen "io_uring" "\"executable\":\"h-io_uring\",\"address\":\"$a.2\",\"port\":7203,\"protocol\":\"tcp\",$all"
    seen "sendfile" "\"port\":7204,\"protocol\":\"tcp\",$all"
    check "caché : 100 processus éclair, tous vus" test "$(grep -o '"port":7205,"protocol":"udp","served":false,"received":0,"sent":1000}' "$work/hidden.json" | wc -l)" = 100
    seen "MPTCP" "\"port\":7206,\"protocol\":\"mptcp\",$all"
    seen "chiffré par le noyau (kTLS)" "\"port\":7207,\"protocol\":\"tcp\",$all"
    seen "données dans des pings" "\"address\":\"$a.2\",\"port\":0,\"protocol\":\"ping\",\"served\":false,\"received\":[0-9]*,\"sent\":100000}"
    seen "protocole inconnu" "\"address\":\"$a.2\",\"port\":0,\"protocol\":\"raw\",$all"
    seen "trames directes" "\"executable\":\"h-trame\",\"address\":\"::\",\"port\":0,\"protocol\":\"frame\",$all"
    install -m 755 "$bin/hidden" "$file"
    check "caché : bloquer ce programme" block_program "$file"
    for method in faux-nom io_uring sendfile rafale mptcp ktls ping brut trame; do
        check "caché : $method est bloqué" refused "not permitted\|io_uring: -1" inside "$file" $method $a.2 7201
    done
    kill -KILL "$(cat "$work/9.pid")"
}

# Independent networks, so at the same time.
for scenario in expiry confirmed frozen refusals programs ports denied denied_frozen hidden; do $scenario >"$work/$scenario.log" 2>&1 & jobs+=($!); done
wait "${jobs[@]}"
for scenario in expiry confirmed frozen refusals programs ports denied denied_frozen hidden; do cat "$work/$scenario.log"; done
check "programmes : plus rien dans le noyau à la fin" not hooks
if [ -e "$work/failed" ]; then echo "Au moins un essai a échoué."; exit 1; fi
echo "Tous les essais ont réussi."
