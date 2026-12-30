# Guard behavior after a single attachment loss

This test loads the existing container egress program twice with independently
frozen prefix maps. One program attaches directly to the managed cgroup. The
other runs through an attached dispatcher. Both apply the same address policy.
The dispatcher returns a deny verdict when its program slot is empty.

## Reproduce

Use the disposable [ADR 002 Debian guest](../README.md#guest) with cgroup v2,
bpffs, Python, iproute2, nftables and bpftool. Build on a Linux system with
Clang, Linux UAPI headers and libbpf headers, from this directory.

```sh
clang-19 -O2 -Wall -Werror -g -target bpf -I/usr/include/x86_64-linux-gnu \
    -c dispatcher.c -o dispatcher.o
clang-19 -O2 -Wall -Werror -g -target bpf -I/usr/include/x86_64-linux-gnu \
    -c ../../../../packages/firewall-guard/egress.c -o egress.o
```

Copy both objects, `run.sh` and `probe.py` to an empty root-owned directory
in the guest. Obtain the guest boot ID from
`/proc/sys/kernel/random/boot_id`, then run `sudo bash run.sh "$BOOT_ID"`
from that directory. The test uses two private namespaces, private cgroups
and private kernel pins. Discard the isolated guest after testing.

## Observations

In Debian 13 with Linux 6.12.122, the unfiltered controls recorded one TCP SYN
and one UDP datagram per destination in both families. The denied destinations
received zero SYNs or datagrams with both hooks installed, with either hook
removed individually or with the dispatcher entry empty. Allowed destinations
still received both protocols after each single attachment loss. Clearing the
dispatcher slot when it held sole enforcement also prevented responses on
four connected sockets. Restoring both paths restored the allowed decisions.

These serialized checks inform [#138](https://github.com/atb00ker/palladium/issues/138).
Production adoption still needs exact program and slot readback, runtime
placement, supervision and policy-change testing. Simultaneous attachment
loss, cgroup migration and published service paths require separate proof.
