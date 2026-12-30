#!/bin/bash
set -euo pipefail
umask 077
cd /run/pd139
test "$(id -u)" = 0
test "$(systemd-detect-virt --vm)" = qemu
test -d /run/pd131
[[ $# == 0 || ( $# == 1 && ( $1 == --tls || $1 == --tls-policy || $1 == --tls-overlap ) ) ]]
mode=${1:-identity}
if [[ $mode != identity ]]; then
    [[ ! -e tls-state && ! -L tls-state && -x decide ]]
fi
hosts=(192.0.2.139 2001:db8:139::2)
matrix=()
if [[ $mode == --tls-policy || $mode == --tls-overlap ]]; then
    for path in /sys/class/net/*/device; do
        test ! -e "$path"
    done
    test -z "$(ip -4 route show default)"
    test -z "$(ip -6 route show default)"
    hosts=(192.0.2.139 192.0.2.140 10.139.0.3 10.139.0.4
           2001:db8:139::2 2001:db8:139::3 fdab:139::3 fdab:139::4)
    matrix=(matrix)
    if [[ $mode == --tls-overlap ]]; then
        devices=(/sys/class/net/*)
        [[ ${devices[*]} == /sys/class/net/lo ]]
        command -v timeout >/dev/null
        matrix=(overlap)
    fi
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
    if [[ $mode != identity ]]; then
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
if (( ${#matrix[@]} )); then
    ip -n "$src" addr add 10.139.0.1/24 dev from139
    ip -n "$src" addr add fdab:139::1/64 dev from139 nodad
    for ip in 192.0.2.140 10.139.0.3 10.139.0.4; do
        ip -n "$dst" addr add "$ip/24" dev to139
    done
    for ip in 2001:db8:139::3 fdab:139::3 fdab:139::4; do
        ip -n "$dst" addr add "$ip/64" dev to139 nodad
    done
fi
{
    echo 'create table inet pd139'
    echo 'add chain inet pd139 input { type filter hook input priority -100; }'
    for ip in "${hosts[@]}"; do
        family=ip
        [[ $ip != *:* ]] || family=ip6
        for port in 28140 28141; do
            echo "add rule inet pd139 input $family daddr $ip tcp dport $port tcp flags & syn == syn counter"
        done
    done
} | ip netns exec "$dst" nft -f -
bpftool prog loadall connect.o "$bp/program" pinmaps "$bp/maps"
for side in a b; do
    for family in 4 6; do
        bpftool cgroup attach "$cg/$side" cgroup_inet${family}_connect pinned "$bp/program/pd139c$family" multi
    done
    echo "workload $side cgroup=$(stat -c %i "$cg/$side")"
    bpftool cgroup show "$cg/$side"
done
if [[ $mode != identity ]]; then
    mkdir -m700 tls-state
    san='subjectAltName=DNS:alpha.test,DNS:beta.test'
    if (( ${#matrix[@]} )); then
        san+=',DNS:wrong.test'
    fi
    for ip in "${hosts[@]}"; do
        san+=",IP:$ip"
    done
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=alpha.test' \
        -addext "$san" \
        -keyout tls-state/key.pem -out tls-state/cert.pem
    bpftool prog load gate.o "$bp/program/gate"
    bpftool cgroup attach "$cg" egress pinned "$bp/program/gate" multi
    ip netns exec "$dst" python3 -I -u visible.py receiver "${matrix[@]}" > tls-state/receiver &
    receiver=$!
    if [[ $mode == --tls-overlap ]]; then
        timeout --kill-after=5 90 nsenter --net="/run/netns/$src" python3 -I -u visible.py relay overlap
    else
        nsenter --net="/run/netns/$src" python3 -I -u visible.py relay "${matrix[@]}"
    fi
else
    ip netns exec "$dst" python3 -I -u proof.py receiver > sink.log &
    receiver=$!
    nsenter --net="/run/netns/$src" python3 -I -u proof.py relay
    cat sink.log
fi
