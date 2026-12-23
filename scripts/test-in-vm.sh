#!/bin/bash
# Runs scripts/test-service.sh, or the script given as argument, as root of a small virtual machine that boots the
# kernel of this one. No sudo, no system package: QEMU comes from a podman
# image, and the virtual machine has no network card and no disk.
set -eu
guest=$(realpath "${1:-$(dirname "$0")/test-service.sh}")
cd "$(dirname "$0")/.."
image=netscope-vm
modules="llc stp garp mrp bridge 8021q veth dummy tls"
tools="ncat mkfifo mv wc bash base64 bpftool cat chmod dirname env grep head id insmod install ip ls mkdir mktemp
       mount mountpoint nsenter ping rm seq setpriv sleep test touch umount uname"

cargo build --release
clang -O2 -Wall -Wextra -Werror -o target/release/hidden scripts/hidden.c
objects=$(dirname "$(ls -t target/release/build/netscoped-*/out/traffic.bpf.o | head -1)")
podman image exists $image || podman build -t $image - <<'FILE'
FROM registry.fedoraproject.org/fedora-minimal:44
RUN dnf5 install -y --setopt=install_weak_deps=False qemu-system-x86-core && dnf5 clean all
FILE

work=$(mktemp -d)
trap 'command rm -rf "${work:?}"' EXIT
root=$work/root
mkdir -p "$root"/{proc,sys,dev,run,tmp,var,modules,usr/bin,usr/lib64} \
    "$root"/repo/{scripts,target/release/build/netscoped-vm/out}
ln -s usr/bin "$root/bin"; ln -s usr/bin "$root/sbin"; ln -s usr/lib64 "$root/lib64"
ln -s bash "$root/usr/bin/sh"; ln -s /run "$root/var/run"
for tool in $tools; do cp -L "$(PATH=/usr/bin:/usr/sbin type -P "$tool")" "$root/usr/bin/"; done
cp target/release/netscope target/release/netscoped target/release/hidden "$root/repo/target/release/"
cp "$objects"/*.bpf.o "$root/repo/target/release/build/netscoped-vm/out/"
cp "$guest" "$root/repo/scripts/guest.sh"
for file in "$root"/usr/bin/* "$root"/repo/target/release/*; do
    ldd "$file" 2>/dev/null | grep -o '/[^ ]*' || true
done | sort -u | while read -r library; do cp -L "$library" "$root/usr/lib64/"; done
for module in $modules; do xzcat "$(modinfo -n "$module")" >"$root/modules/$module.ko"; done
cat >"$root/init" <<INIT
#!/bin/bash
export PATH=/usr/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mount -t tmpfs run /run; mount -t bpf bpf /sys/fs/bpf
mount -t securityfs security /sys/kernel/security
for module in $modules; do insmod /modules/\$module.ko; done
bash /repo/scripts/guest.sh && echo VM-SUCCESS
echo b >/proc/sysrq-trigger
INIT
chmod +x "$root/init"; chmod -R a+rX "$root"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) >"$work/initrd"
command rm -rf "${root:?}"
cp "/lib/modules/$(uname -r)/vmlinuz" "$work/vmlinuz"

# :Z lets the container read this temporary directory under SELinux.
timeout 90 podman run --rm --network none --device /dev/kvm -v "$work:/vm:Z" $image \
    qemu-system-x86_64 -accel kvm -cpu host -smp 4 -m 1024 -nographic -nic none -no-reboot \
    -kernel /vm/vmlinuz -initrd /vm/initrd \
    -append "console=ttyS0 quiet loglevel=3 panic=-1 rdinit=/init" </dev/null | tee "$work/log"
grep -q VM-SUCCESS "$work/log"
