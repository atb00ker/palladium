#!/usr/bin/env bash
# Checks each kind of rule against a real AppArmor kernel in a disposable virtual machine without
# a network. Usage: scripts/tests/enforcement.sh [KERNEL_IMAGE]
# Needs QEMU, cpio, apparmor and dbus-daemon. Without an image it downloads Ubuntu's kernel.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

target=x86_64-unknown-linux-musl
build="${ENFORCEMENT_FOLDER:-target/enforcement}"
root="$build/root"

if [[ $# -gt 0 ]]; then
  kernel="$1"
else
  kernel="$(find "$build/kernel" -name 'vmlinuz-*' 2>/dev/null | sort | tail -1 || true)"
  if [[ -z "$kernel" ]]; then
    mkdir -p "$build/kernel"
    package="$(apt-cache depends linux-image-virtual | awk '/Depends: linux-image/ {print $2; exit}')"
    (cd "$build/kernel" && apt-get download "$package" && dpkg-deb -x "$package"_*.deb .)
    kernel="$(find "$build/kernel" -name 'vmlinuz-*' | head -1)"
  fi
fi

cargo build --quiet --target "$target" -p palladium-enforcement -p palladium-helper

rm -rf "$root"
mkdir -p "$root"/{proc,sys,dev,run,tmp,srv,etc/apparmor.d,usr/lib/palladium}

# Copies a program with the shared libraries it needs.
install_program() {
  install -D "$1" "$root$1"
  while read -r library; do
    install -D "$library" "$root$library"
  done < <(ldd "$1" | grep -o '/[^ ]*')
}
install_program /usr/sbin/apparmor_parser
install_program /usr/bin/dbus-daemon
install_program /usr/bin/dbus-send

cp -R /etc/apparmor.d/{abi,abstractions,tunables} "$root/etc/apparmor.d/"
install -D /etc/apparmor/parser.conf "$root/etc/apparmor/parser.conf"
if [[ -f /usr/share/apparmor-features/features ]]; then
  install -D /usr/share/apparmor-features/features "$root/usr/share/apparmor-features/features"
fi
cp scripts/tests/bus.conf "$root/etc/bus.conf"
echo 'root:x:0:0::/:/bin/false' >"$root/etc/passwd"
install "target/$target/debug/guest" "$root/init"
install "target/$target/debug/palladium-helper" "$root/usr/lib/palladium/apply"
for name in probe tool peer; do
  install "target/$target/debug/probe" "$root/srv/$name"
done
(cd "$root" && find . | cpio --quiet -o -H newc -R 0:0) >"$build/initrd"

timeout 240 qemu-system-x86_64 -accel kvm -accel tcg -m 1024 -smp 2 -nographic -no-reboot -nic none \
  -kernel "$kernel" -initrd "$build/initrd" \
  -append "console=ttyS0 quiet loglevel=3 panic=-1 apparmor=1 security=apparmor" |
  tr -d '\r' | tee "$build/output.txt"
grep -q '^ENFORCEMENT PASSED' "$build/output.txt"
