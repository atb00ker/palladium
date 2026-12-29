#!/usr/bin/env bash
# Run once in a fresh disposable QEMU guest. Discard the guest after the experiment.
set -euo pipefail

[[ $(systemd-detect-virt --vm) == qemu && $UID != 0 && ${1:-} == --disposable-guest ]] || exit 2
[[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]] || exit 2
sudo -n mkdir /run/pd131
sudo ip netns add pd131
sudo ip link add pdroute type veth peer name pdsink netns pd131
sudo ip link set pdroute up
sudo ip -n pd131 link set pdsink up
sudo ip -n pd131 link set lo up
for prefix in 10.211.0. 198.51.100.; do
    sudo ip addr add "${prefix}1/24" dev pdroute
    sudo ip -n pd131 addr add "${prefix}2/24" dev pdsink
done
for prefix in fdab:: 2001:db8::; do
    sudo ip addr add "${prefix}1/64" dev pdroute nodad
    sudo ip -n pd131 addr add "${prefix}2/64" dev pdsink nodad
done
sudo ip -n pd131 route add default via 10.211.0.1
sudo ip -n pd131 -6 route add default via fdab::1
sudo systemd-run --unit=pd131receiver ip netns exec pd131 python3 "$PWD/traffic.py" serve

# The host-guard test owns its own slices and attachments.
if [[ ${2:-} == --receiver-only ]]; then
    exit 0
fi

for mode in system user; do
    manager=(sudo)
    flags=()
    if [[ $mode == user ]]; then
        manager=()
        flags=(--user)
    fi
    for side in 0 1; do
        slice="pd131${side}.slice"
        "${manager[@]}" systemd-run "${flags[@]}" --slice="$slice" --unit="pdhold$side" sleep infinity
        path=$("${manager[@]}" systemctl "${flags[@]}" show "$slice" -p ControlGroup --value)
        [[ $path == */"$slice" ]]
        pin="/sys/fs/bpf/pd131$mode$side"
        sudo mkdir "$pin"
        sudo bpftool prog load "$side.o" "$pin/guard" pinmaps "$pin"
        sudo bpftool cgroup attach "/sys/fs/cgroup$path" egress pinned "$pin/guard" multi
        sudo bpftool cgroup show "/sys/fs/cgroup$path"
    done
done
