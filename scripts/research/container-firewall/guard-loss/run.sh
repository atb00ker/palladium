#!/usr/bin/env bash
# Run in a disposable QEMU guest with compiled objects in the fixture directory.
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
[[ $(id -u) == 0 && $(systemd-detect-virt --vm) == qemu ]]
[[ $(cat /proc/sys/kernel/random/boot_id) == "${1:?expected guest boot ID}" ]]
[[ $(stat -fc '%T' /sys/fs/cgroup) == cgroup2fs ]]
lab=pd_guard_loss
src=pd_guard_src
dst=pd_guard_dst
cg=/sys/fs/cgroup/$lab
pins=/sys/fs/bpf/$lab
for path in "$cg" "$pins" "/run/netns/$src" "/run/netns/$dst" ready; do
    [[ ! -e $path && ! -L $path ]]
done
receiver=
cleanup() {
    if [[ -n $receiver ]]; then
        kill "$receiver" 2>/dev/null || true
        wait "$receiver" 2>/dev/null || true
    fi
    for program in "$pins/direct/program" "$pins/dispatcher/program"; do
        if [[ -e $program ]]; then
            bpftool cgroup detach "$cg" egress pinned "$program" 2>/dev/null || true
        fi
    done
    rmdir "$cg/work" "$cg" 2>/dev/null || true
    rm -f -- "$pins"/{direct,routed}/{program,prefixes,counts} "$pins"/dispatcher/{program,policy_slot}
    rmdir "$pins"/{direct,routed,dispatcher} "$pins" 2>/dev/null || true
    rm -f -- ready
    ip netns del "$src" 2>/dev/null || true
    ip netns del "$dst" 2>/dev/null || true
    for path in "$cg" "$pins" "/run/netns/$src" "/run/netns/$dst" ready; do
        [[ ! -e $path ]] || { echo "Fixture cleanup required at $path" >&2; exit 1; }
    done
}
trap cleanup EXIT

mkdir -m 700 "$cg" "$cg/work" "$pins" "$pins/"{direct,routed,dispatcher}
ip netns add "$src"
ip netns add "$dst"
ip -n "$src" link add wgsrc type veth peer name wgdst netns "$dst"
ip -n "$src" link set lo up
ip -n "$dst" link set lo up
ip -n "$src" link set wgsrc up
ip -n "$dst" link set wgdst up
ip -n "$src" addr add 192.0.2.221/24 dev wgsrc
ip -n "$src" addr add 2001:db8:138::1/64 dev wgsrc nodad
for address in 192.0.2.222 192.0.2.223; do
    ip -n "$dst" addr add "$address/24" dev wgdst
done
for address in 2001:db8:138::2 2001:db8:138::3; do
    ip -n "$dst" addr add "$address/64" dev wgdst nodad
done

ip netns exec "$dst" nft -f - <<'RULES'
create table inet pd_guard_loss
add chain inet pd_guard_loss ingress { type filter hook input priority -100; }
add rule inet pd_guard_loss ingress ip daddr 192.0.2.222 tcp dport 28138 tcp flags & syn == syn counter
add rule inet pd_guard_loss ingress ip daddr 192.0.2.222 udp dport 28138 counter
add rule inet pd_guard_loss ingress ip6 daddr 2001:db8:138::2 tcp dport 28138 tcp flags & syn == syn counter
add rule inet pd_guard_loss ingress ip6 daddr 2001:db8:138::2 udp dport 28138 counter
add rule inet pd_guard_loss ingress ip daddr 192.0.2.223 tcp dport 28138 tcp flags & syn == syn counter
add rule inet pd_guard_loss ingress ip daddr 192.0.2.223 udp dport 28138 counter
add rule inet pd_guard_loss ingress ip6 daddr 2001:db8:138::3 tcp dport 28138 tcp flags & syn == syn counter
add rule inet pd_guard_loss ingress ip6 daddr 2001:db8:138::3 udp dport 28138 counter
RULES

for name in direct routed; do
    bpftool prog load egress.o "$pins/$name/program" pinmaps "$pins/$name"
done
bpftool prog load dispatcher.o "$pins/dispatcher/program" pinmaps "$pins/dispatcher"
ip netns exec "$dst" python3 -I -u probe.py receiver &
receiver=$!
nsenter --net="/run/netns/$src" python3 -I -u probe.py
