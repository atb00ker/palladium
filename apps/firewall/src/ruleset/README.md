# Linux Version 2 Output Fixture

`generate_for_version` and `add_cgroup_for_version` take the active policy
version explicitly. The Linux service still calls the version 1 wrappers.

With version 2 enabled in a fixture, every original workload packet reaches a
cgroup verdict or the classification queue. This includes established flows,
loopback, DNS and sockets owned by system users. Cached desktop identity can
decide for an app unit. Executable rules in a shared session, service or
desktop unit need socket attribution. When the classifier is absent, a
restrictive table drops unresolved packets and keeps its kernel verdicts.
Route prefix sets are used only for Skip Exit Node.

The host can register a dedicated TCP management listener by cgroup and port.
The exception matches conntrack replies leaving a non-loopback interface.
An incoming SYN records the verified listener's conntrack ID and endpoint tuple
for the SYN-ACK. Established management sessions need their conntrack state to
be observed before changing policies. DHCP exemptions identify a dedicated client cgroup,
address family, source port and destination port. The remaining maintenance
rules cover kernel IPv6 neighbor discovery and MLDv2 report packets. AppArmor
continues to provide an independent permission layer.

## Service Adoption

- Start the NFQUEUE consumers before installing a confirmed version 2 table.
  Keep the table, the queued-packet classifier, and incremental cgroup updates
  on the same policy generation. Evaluate queued packets with the shared
  version 2 decision after resolving the socket owner. Cover low UIDs, local
  TCP listener handshakes, shared descriptors, and translated socket tuples.
  Unknown owners under a restrictive policy must stay blocked. Check queue
  capacity and repeated per-socket attribution under mixed-application load.
- For an unresolved TCP peer name, use the bounded ClientHello parser and
  withhold application payload while the verdict is pending. Apply the decision
  to the same live flow under its current policy generation. A DNS question or
  cached answer cannot identify another connection's peer. For a flow without
  an observable name, apply the shared address and unknown-name decision.
  Check both site modes, old flows, NAT, loopback and daemon restart before
  retaining any approval in the live table.
- Apply and invalidate site approvals and waiting watches with the policy and
  socket lifetime. Preserve verified state for route-only refreshes and
  discard stale approvals on changes to the confirmed policy. Use the actual
  outgoing path to compute Skip Exit Node. Uncached executables require a
  route-time verdict and reroute on their first packet. The current kernel
  route chain can mark an already classified app cgroup.
- Verify the actual management transport, service cgroup and TCP port before
  a remote change. Preserve the active confirmed policy on failure and use
  the confirmed backup and rollback protocol for activation and restart.
  Exercise dynamic DHCP, resolver and VPN service lifetimes on supported
  distributions. Link-layer sockets and network namespaces outside the
  host's `inet output` hook need their own capture decisions.

## Run

Build the Linux test binary with `cargo test -p palladium-firewalld --no-run`.
In a disposable Linux guest with Python 3, iproute2, nftables, cgroup v2 and
NFQUEUE support, pass the named `palladium_firewalld-*` test binary to the
fixture as root.

```sh
python3 scripts/tests/firewall-linux-v2.py /path/to/palladium_firewalld-test
```

The fixture starts an isolated network and PID namespace, uses dedicated
cgroup subtrees and runs a test-only NFQUEUE consumer with address rules. A
peer namespace listens on paired IPv4 and IPv6 LAN, simulated VPN and public
test links. The fixture checks first packets, existing TCP flows, DNS, a
desktop cgroup rule, same-cgroup executable attribution, loopback DNS, queue loss,
scoped management replies and legacy rollback. A separate table enables
conntrack before the first exchange. The peer does not send traffic to the
internet. Timed confirmation and the actual daemon, TLS, desktop and VPN
workflows belong to the subsequent service adoption checks.
