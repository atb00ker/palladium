#!/bin/bash
set -euo pipefail
umask 077
cd /run/pd139
test "$(id -u)" = 0
test "$(systemd-detect-virt --vm)" = qemu
test -d /run/pd131
[[ $# == 0 || ( $# == 1 && $1 == --tls ) ]]
mode=${1:-identity}
if [[ $mode == --tls ]]; then
    [[ ! -e tls-state && ! -L tls-state && -x decide ]]
fi
src=pd139src
dst=pd139dst
bp=/sys/fs/bpf/pd139
cg=/sys/fs/cgroup/pd139
for path in /run/netns/$src /run/netns/$dst "$cg" "$bp"; do
    test ! -e "$path"
done
receiver=
cleanup() {
    set +e
    if test -n "$receiver"; then
        kill "$receiver" 2>/dev/null
        wait "$receiver" 2>/dev/null
    fi
    for side in a b; do
        for family in 4 6; do
            bpftool cgroup detach "$cg/$side" cgroup_inet${family}_connect pinned "$bp/program/pd139c$family" 2>/dev/null
        done
        rmdir "$cg/$side" 2>/dev/null
    done
    if [[ $mode == --tls ]]; then
        bpftool cgroup detach "$cg" egress pinned "$bp/program/gate" 2>/dev/null
        rm -f "$bp/program/gate" tls-state/{receiver,cert.pem,key.pem}
        rmdir tls-state 2>/dev/null
        [[ ! -e tls-state ]] || exit 1
    fi
    rmdir "$cg" 2>/dev/null
    rm -f "$bp/program/pd139c4" "$bp/program/pd139c6" "$bp/maps/requested"
    rmdir "$bp"/{program,maps} "$bp" 2>/dev/null
    ip netns del "$src" 2>/dev/null
    ip netns del "$dst" 2>/dev/null
    for path in /run/netns/$src /run/netns/$dst "$cg" "$bp"; do
        test ! -e "$path" || { echo "CLEANUP REQUIRED $path"; exit 1; }
    done
    echo "fixture cgroups, pins, and namespaces removed"
}
trap cleanup EXIT
mkdir -m700 "$cg" "$cg"/{a,b} "$bp" "$bp"/{program,maps}
ip netns add "$src"
ip netns add "$dst"
ip -n "$src" link add from139 type veth peer name to139 netns "$dst"
ip -n "$src" link set lo up
ip -n "$src" link set from139 up
ip -n "$dst" link set lo up
ip -n "$dst" link set to139 up
ip -n "$src" addr add 192.0.2.138/24 dev from139
ip -n "$src" addr add 2001:db8:139::1/64 dev from139 nodad
ip -n "$dst" addr add 192.0.2.139/24 dev to139
ip -n "$dst" addr add 2001:db8:139::2/64 dev to139 nodad
ip netns exec "$dst" nft -f - <<RULES
create table inet pd139
add chain inet pd139 input { type filter hook input priority -100; }
add rule inet pd139 input ip daddr 192.0.2.139 tcp dport 28140 tcp flags & syn == syn counter
add rule inet pd139 input ip daddr 192.0.2.139 tcp dport 28141 tcp flags & syn == syn counter
add rule inet pd139 input ip6 daddr 2001:db8:139::2 tcp dport 28140 tcp flags & syn == syn counter
add rule inet pd139 input ip6 daddr 2001:db8:139::2 tcp dport 28141 tcp flags & syn == syn counter
RULES
bpftool prog loadall connect.o "$bp/program" pinmaps "$bp/maps"
for side in a b; do
    for family in 4 6; do
        bpftool cgroup attach "$cg/$side" cgroup_inet${family}_connect pinned "$bp/program/pd139c$family" multi
    done
    echo "workload $side cgroup=$(stat -c %i "$cg/$side")"
    bpftool cgroup show "$cg/$side"
done
if [[ $mode == --tls ]]; then
    mkdir -m700 tls-state
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=alpha.test' \
        -addext 'subjectAltName=DNS:alpha.test,DNS:beta.test,IP:192.0.2.139,IP:2001:db8:139::2' \
        -keyout tls-state/key.pem -out tls-state/cert.pem
    bpftool prog load gate.o "$bp/program/gate"
    bpftool cgroup attach "$cg" egress pinned "$bp/program/gate" multi
    ip netns exec "$dst" python3 -I -u visible.py receiver > tls-state/receiver &
    receiver=$!
    nsenter --net="/run/netns/$src" python3 -I -u visible.py relay
else
    ip netns exec "$dst" python3 -I -u proof.py receiver > sink.log &
    receiver=$!
    nsenter --net="/run/netns/$src" python3 -I -u proof.py relay
    cat sink.log
fi
