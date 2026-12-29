# Linux Version 2 Output Fixture

The daemon passes the current policy version to full and incremental nftables
updates and to queued socket attribution. Version 2 puts original workload
traffic through a cgroup verdict or the classification queue. Cached desktop
identities apply within their dedicated unit. Executables in shared scopes
need an unambiguous socket owner. Restrictive rules fail closed on unresolved
packets if the classifier disappears.

The host can register a dedicated TCP management listener by cgroup and port.
An incoming SYN records its verified listener, conntrack ID and endpoint tuple
before the SYN-ACK. The exception covers that listener's replies. Dedicated
DHCP rules use the client's cgroup and port pair. Essential kernel IPv6
neighbor discovery and MLDv2 reports have their own rules. AppArmor operates
independently.

The daemon keeps confirmed policy on disk and rolls back unconfirmed trials.
Version and rule changes invalidate previous site decisions. Route-only
updates keep the decisions associated with the same live flow. For an
uncached executable, the queue can mark an allowed first packet for Linux
to reroute through the main table when Skip Exit Node applies.

## Run

In a disposable Linux guest with Python 3, iproute2, nftables, cgroup v2 and
NFQUEUE support, build and run the production daemon fixture as root.

```sh
cargo build --locked -p palladium-firewalld
sudo python3 scripts/tests/firewall-linux-v2.py target/debug/palladium-firewalld --daemon
```

The fixture uses isolated network, mount and PID namespaces and dedicated
cgroups. A peer namespace listens on paired IPv4 and IPv6 LAN, VPN and
simulated public destinations. The test covers first packets, existing TCP
flows, DNS, a desktop cgroup rule, same-cgroup executable attribution,
ordinary inbound TCP, scoped management replies, timed rollback, and queue
loss. It also checks the outgoing interface for the first TCP and UDP
traffic with a simulated exit node. No public network access is required.

For standalone ruleset testing, build with
`cargo test --locked -p palladium-firewalld --no-run` and pass the named
`palladium_firewalld-*` test binary without `--daemon`. This mode uses a
test-only NFQUEUE consumer with address rules.
