#!/bin/bash
# Installs, uses and uninstalls NetScope in a virtual Fedora that boots the
# kernel of this machine, with its real systemd and SELinux enforcing. No sudo,
# nothing installed here: the virtual machine has no network card and no disk.
set -eu
cd "$(dirname "$0")/.."
cargo build --release
podman image exists netscope-vm || { echo "Lancez d'abord : scripts/test-in-vm.sh"; exit 1; }
podman image exists netscope-fedora || podman build -t netscope-fedora - <<'FILE'
FROM registry.fedoraproject.org/fedora-minimal:44
RUN dnf5 install -y --setopt=install_weak_deps=False systemd selinux-policy-targeted policycoreutils \
    iproute iputils nmap-ncat procps-ng util-linux bpftool findutils kmod && dnf5 clean all
FILE

work=$(mktemp -d)
trap 'command rm -rf "${work:?}"' EXIT
mkdir -p "$work"/{extra/repo/target/release,extra/repo/scripts,extra/modules,extra/etc/systemd/system}
extra=$work/extra
cp target/release/netscope target/release/netscoped "$extra/repo/target/release/"
cp scripts/install.sh scripts/uninstall.sh "$extra/repo/scripts/"; cp -r systemd "$extra/repo/"
for module in veth dummy; do xzcat "$(modinfo -n $module)" >"$extra/modules/$module.ko"; done

cat >"$extra/init" <<'INIT'
#!/bin/bash
# SELinux can only label a normal file system: copy everything to one.
export PATH=/usr/bin:/usr/sbin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mount -t selinuxfs none /sys/fs/selinux
insmod /modules/veth.ko; insmod /modules/dummy.ko
load_policy -i || echo "ÉCHEC   politique SELinux"
mount -t tmpfs -o mode=755,size=80% root /mnt
cp -a /usr /etc /var /bin /sbin /lib /lib64 /repo /mnt/ && mkdir -p /mnt/{proc,sys,dev,run,tmp,root,home,mnt}
setfiles -r /mnt /etc/selinux/targeted/contexts/files/file_contexts /mnt
umount /sys/fs/selinux
exec switch_root /mnt /usr/lib/systemd/systemd
INIT
cat >"$extra/etc/systemd/system/netscope-test.service" <<'UNIT'
[Unit]
Requires=basic.target
After=basic.target
[Service]
Type=oneshot
ExecStart=/bin/bash /repo/guest.sh
StandardOutput=file:/dev/console
StandardError=file:/dev/console
UNIT
cat >"$extra/repo/guest.sh" <<'GUEST'
trap 'sleep 1; echo b >/proc/sysrq-trigger' EXIT
failed=0
check() { local name=$1; shift
    if "$@" >/tmp/out 2>&1; then echo "ok      $name"; else echo "ÉCHEC   $name"; head -20 /tmp/out; failed=1; fi; }
not() { ! "$@"; }
says() { local text=$1; shift; "$@" 2>&1 | tee /tmp/said | grep -qF -- "$text" || { cat /tmp/said; return 1; }; }
as() { setpriv --reuid="$1" --clear-groups "${@:2}"; }
ask() { printf '%s\n' "$1" | as 1000 ncat -U /run/netscope/netscoped.sock; }
status() { ask '{"request":"status"}'; }
up() { for _ in $(seq 40); do [ -S /run/netscope/netscoped.sock ] && status | grep -q status && return; sleep 0.1; done; return 1; }
files() { find / -xdev \( -name '*netscope*' -o -name '*filtres.json*' \) -not -path '/repo*' -not -name 'netscope-test*' 2>/dev/null
    find /run -name '*netscope*' -not -name '*netscope-test*' 2>/dev/null; }
hooks() { bpftool prog show | grep -E "name (arriving|leaving|deny_)"; }
pid() { systemctl show -P MainPID netscoped; }

setenforce 1; useradd -u 1000 anzu 2>/dev/null || echo "essai:x:1000:1000::/:/bin/sh" >>/etc/passwd
dmesg -C
ip link add card0 type dummy; ip addr add 10.99.1.1/24 dev card0; ip link set card0 up; ip link set lo up
check "SELinux est actif" test "$(getenforce)" = Enforcing
check "sans sudo : refusé" says "avec sudo" as 1000 bash /repo/scripts/install.sh
check "utilisateur non précisé : refusé" says "précisez" bash /repo/scripts/install.sh
/repo/target/release/netscoped --uid 1000 & sleep 0.5
check "service lancé à la main : refusé" says "à la main" env SUDO_UID=1000 bash /repo/scripts/install.sh
check "ces refus n'ont rien installé" test -z "$(files | grep -v '^/run')"
kill %1; wait
rm -rf /run/netscope
export SUDO_UID=1000
check "installer" says "NetScope est installé" bash /repo/scripts/install.sh
check "le service répond à l'utilisateur" says '"filters":[]' status
check "aucun filtre dans le noyau" not hooks
check "un autre utilisateur est refusé" says not_allowed eval "echo '{\"request\":\"status\"}' | as 1001 ncat -U /run/netscope/netscoped.sock"
check "lancé au démarrage" says enabled systemctl is-enabled netscoped
check "le service n'est pas root" not grep -qP '^Uid:.*\t0\b' "/proc/$(pid)/status"
check "seulement trois droits" grep -q 'CapPrm:.000000c000001000' "/proc/$(pid)/status"
check "aucun droit de plus possible" grep -q 'CapBnd:.000000c000001000' "/proc/$(pid)/status"
echo "        domaine SELinux : $(cat "/proc/$(pid)/attr/current" | tr -d '\0')"
systemd-analyze security netscoped --no-pager | tail -1

check "les programmes sont observés" says '"flows"' ask '{"request":"programs"}'
check "filtre en entrée" says '"trial"' ask '{"request":"add","rule":{"traffic":{"direction":"in","card":"card0","network":"10.99.1.9","protocol":null,"port":null}}}'
check "filtre en sortie" says '"trial"' ask '{"request":"add","rule":{"traffic":{"direction":"out","card":"card0","network":"10.99.1.8","protocol":null,"port":null}}}'
cp "$(type -P ncat)" /usr/local/bin/blocked
check "filtre d'un programme" says '/usr/local/bin/blocked' ask '{"request":"add","rule":{"program":{"path":"/usr/local/bin/blocked"}}}'
check "le programme est bloqué" says "not permitted" /usr/local/bin/blocked -w 1 10.99.1.7 80
ask '{"request":"confirm","id":1}' >/dev/null
check "confirmer est enregistré" says '"unsaved":false' ask '{"request":"confirm","id":3}'
check "la liste n'est lisible que par le service" not as 1000 cat /var/lib/netscope/filtres.json

systemctl restart netscoped; up
check "après un redémarrage : la liste est là" says '/usr/local/bin/blocked' status
check "après un redémarrage : l'essai non confirmé est oublié" not says 10.99.1.8 status
check "après un redémarrage : tout est désactivé" test "$(status | grep -o restarted | wc -l)" = 2
check "après un redémarrage : rien dans le noyau" not hooks
check "un ancien filtre se réactive, à l'essai" says '"trial"' ask '{"request":"enable","id":2}'
ask '{"request":"confirm","id":2}' >/dev/null
check "il bloque" says "not permitted" /usr/local/bin/blocked -w 1 10.99.1.7 80
pkill -KILL -x netscoped; sleep 0.3
check "secours sans le service : plus rien dans le noyau" not hooks
sleep 1; up
check "le service est revenu, tout désactivé" test "$(status | grep -o restarted | wc -l)" = 2
check "netscope secours" says "désactivés" as 1000 netscope secours
check "mettre à jour" says "NetScope est installé" bash /repo/scripts/install.sh
check "la mise à jour garde la liste" says '/usr/local/bin/blocked' status
systemctl stop netscoped
echo '[{' >/var/lib/private/netscope/filtres.json; systemctl start netscoped; up
check "une liste abîmée n'empêche pas le service" says '"filters":[]' status

check "désinstaller" says "désinstallé" bash /repo/scripts/uninstall.sh
check "plus aucun fichier" test -z "$(files)"; files
check "plus de service" not systemctl cat netscoped
check "plus rien dans le noyau" not hooks
check "désinstaller deux fois ne gêne pas" says "désinstallé" bash /repo/scripts/uninstall.sh
check "SELinux n'a rien refusé à NetScope" not eval "dmesg | grep avc: | grep -E 'netscope|netscoped'"
[ $failed = 0 ] && echo VM-SUCCESS
GUEST
chmod +x "$extra/init" "$extra"/repo/scripts/*.sh; chmod -R a+rX "$extra"

# Two archives, one after the other: the kernel unpacks both.
container=$(podman create netscope-fedora true)
podman export "$container" >"$work/fedora.tar"; podman rm "$container" >/dev/null
mkdir "$work/root"
tar -xf "$work/fedora.tar" -C "$work/root" --exclude='dev/*' && command rm -f "$work/fedora.tar"
chmod -R u+rwX "$work/root"
{ (cd "$work/root" && find . | cpio -o -H newc -R 0:0 --quiet); (cd "$extra" && find . | cpio -o -H newc -R 0:0 --quiet); } |
    gzip -1 >"$work/initrd"
command rm -rf "${work:?}/root"
cp "/lib/modules/$(uname -r)/vmlinuz" "$work/vmlinuz"
timeout 60 podman run --rm --network none --device /dev/kvm -v "$work:/vm:Z" netscope-vm \
    qemu-system-x86_64 -accel kvm -cpu host -smp 4 -m 4096 -nographic -nic none -no-reboot \
    -kernel /vm/vmlinuz -initrd /vm/initrd \
    -append "console=ttyS0 quiet loglevel=3 panic=-1 rdinit=/init selinux=1 enforcing=0 systemd.show_status=0 systemd.unit=netscope-test.service systemd.getty_auto=no systemd.default_device_timeout_sec=1" \
    </dev/null | tee "$work/log"
grep -q VM-SUCCESS "$work/log"
