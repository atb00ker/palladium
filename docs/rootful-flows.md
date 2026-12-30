# Rootful bridge and published service measurements

These are isolated [ADR 002](adr/002-container-enforcement.md) tests for [#138](https://github.com/atb00ker/palladium/issues/138). The [OCI launch interlock](rootful-launch.md) still refuses published ports. The service test measures why.

## Reproduce

Prepare the disposable guest from the launch interlock guide, including the [host guard test driver](container-guard.md#reproduce-the-isolated-test). Keep the unmodified image, private `pd131` namespace and dual-stack bridges. Copy the following files with their repository-relative paths.

- `scripts/research/container-firewall/{measure,traffic,published}.py`
- `scripts/tests/{container-guard,rootful-guard,rootful_bridge,rootful-published}.py`

Run each test separately with an ordinary guest login. Use a fresh guest for network changes. Never run these experiments on an existing deployment. The published test binds only the two addresses on the private guest test link. It expects Docker 26 with IPv4 DNAT and the default IPv6 proxy, and Podman with Netavark DNAT on both families. A different path fails the measurement.

```sh
python3 scripts/tests/rootful-guard.py podman --bridge
python3 scripts/tests/rootful-published.py podman
python3 scripts/tests/rootful-guard.py docker --bridge
python3 scripts/tests/rootful-published.py docker
```

The observation rules only count packets. Each test creates and removes private nftables tables and leaves the engine's own tables to the engine. Discard the isolated guest after testing.

## Host and peer

The bridge test uses the real OCI interlock. One same-image sibling allows only the two bridge gateway addresses. The other excludes exactly those addresses. Both contact the host and a third, ordinary peer on that bridge, using ports 28138 and 28139 respectively. The peer has the fixed IPv4 suffix `.80` and IPv6 suffix `::80`. Separate counters at INPUT in each receiving namespace measure SYNs and datagrams. Each client starts with a denied SYN.

On Debian 13, Docker 26 and Podman 5.4 each passed both policies on first start and a second approved start. In all eight runs the guard counted allows and drops on both transports and families. The intended receiver saw one SYN and one datagram per allowed address. Neither receiver observed a denied SYN or datagram. Four further unarmed starts failed without incrementing guard or receiver counters.

## Published services

The service test uses the standalone guard driver with a trusted echo fixture and the default runtime. It does not grant the OCI interlock any exception. It creates a separate guarded parent per policy, holds admission over each explicit start, and verifies the guard before traffic and after stopping. The test repeats with the same container and pinned guard.

A peer at `10.211.0.2` and `fdab::2` contacts port 28150 on `10.211.0.1` and `fdab::1`. The service listens on port 28152. For every UDP request the **same socket** attempts both a reply and an independent datagram to port 28151 at the external peer. The test checks the client, observed UDP sender, cgroup decisions, host forwarding direction, original conntrack addresses and port, DNAT status and translated service port. Separate host INPUT and OUTPUT counters distinguish local IPv6 proxy traffic.

| Engine and path | Peer seen by the service | External peer allowed | External peer excluded |
| --- | --- | --- | --- |
| Podman IPv4 and IPv6, Docker IPv4 | External peer | TCP and UDP replies, independent datagram | No TCP handshake, UDP reply or independent datagram |
| Docker IPv6 proxy | Bridge gateway `fdff:26::1` | Independent datagram only | TCP and UDP replies only |

Both engines reproduced the table on first start and a second approved start under both guard policies. On direct DNAT paths the address-only guard blocks replies to an excluded client, including the TCP handshake. On the observed Docker IPv6 path a client could connect to the proxy while the service response timed out. Both transports passed through host INPUT and local OUTPUT, with zero matching forwarded DNAT packets. The guard applied its rule to the gateway. The client address alone cannot describe this path.

On Debian 13 with kernel `6.12.122+deb13-amd64` and Podman 5.4.2, a
[passive IPv4 UDP observation](../scripts/research/container-firewall/published-conntrack/README.md)
matched the exact host veth packet to a confirmed zone 0 DNAT entry in the
reply direction. The same lookup in zone 1 missed. Socket delivery, the
echo reply and the independent send shared one kernel socket cookie. The
echo reversed the translated tuple, and the independent send used a
different destination port. The installed guard and existing forwarding
and packet checks passed under the permitted policy.

## Proposed conditions for publication

This is a design constraint for a separate kernel and supervisor review. No reply exception is implemented here.

1. Approve an exact publication by engine, owner, deployment, container, fresh incarnation, policy generation, network namespace, bridge endpoint, protocol, family, host address and port, and internal address and port. Recheck actual placement while init is paused. Refuse ambiguous, wildcard, proxy and unsupported paths.
2. Require host evidence of an original-direction DNAT request for that mapping and actual delivery to the intended listener before authorizing a response. Pair the host-side observation after translation with a cgroup receive observation. The one-shot UDP measurement confirms their order on one direct path. Lifetime, reuse and other paths still need kernel tests. A direct peer request, a source port or a generic established-flow match cannot grant authority.
3. At the existing cgroup egress boundary, permit only a proven reverse tuple for the same incarnation and socket. Tie TCP to passive establishment, including proof for SYN-ACK and the accepted child. Reject active opens. For UDP, consume a bounded, short-lived response allowance per delivered request, tied to the receiving socket. A new destination port from that same socket still needs normal egress permission.
4. Keep reply state bounded and ephemeral. A missing hook, stale mapping, changed generation, expired entry or full map must never broaden egress. Inhibit restarts on uncertainty. Retain the last confirmed address guard, stop the affected workload if containment is lost, drain sockets, and revalidate the whole binding before restarting. Never restore reply grants from disk or reuse them across starts.
5. Require tests of endpoint reuse, rebind, proxy and direct traffic, listener shutdown, stale state, saturation, policy change, supervisor loss, engine restart and reboot before enabling this profile. These experiments establish explicit restarts only. They do not cover Docker's nftables backend, ZTNET, alternate topologies or automatic recovery.
