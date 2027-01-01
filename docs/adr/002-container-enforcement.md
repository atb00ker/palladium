# ADR 002. Contain managed Linux workloads before startup

## Status

Research decision for [#131](https://github.com/atb00ker/palladium/issues/131). The [reproduction guide and harness](../../scripts/research/container-firewall/README.md) run in disposable guests. This decision adds no production support. [ADR 001](001-firewall.md) still governs application enforcement.

## Decision

Use a host-managed cgroup v2 egress program on a dedicated, precreated parent for each restricted workload. Require a trusted launch path that places every workload process under that parent before it can originate traffic. Make this a prerequisite for each engine and network mode. A late start event cannot supply this ordering.

### Image repository policy

The implementation in [#130](https://github.com/atb00ker/palladium/issues/130)
will select container rules by canonical image repository on Docker and
Podman. A rule for `docker.io/atb00ker/palladium` applies to each verified
workload from that repository across image updates, container renames and
recreation. The registry and full repository path are part of the key.

| Runtime observation | Repository policy |
| --- | --- |
| Docker resolved `atb00ker/palladium:v1` to Docker Hub | `docker.io/atb00ker/palladium` |
| Podman resolved `docker.io/atb00ker/palladium:v2` | `docker.io/atb00ker/palladium` |
| A verified digest reference under `docker.io/atb00ker/palladium` | `docker.io/atb00ker/palladium` |
| `registry.example/atb00ker/palladium:v2` | `registry.example/atb00ker/palladium` |
| A short name with no trusted repository resolution | Unresolved |

The host must corroborate the resolved repository and exact image before
applying the policy. A mutable local tag, a matching digest in another
repository, or workload-supplied metadata cannot establish that match.
An unresolved identity cannot authorize a managed start.

Stock Podman can report a repository digest for a locally assigned alias.
Inventory still reports observed repository metadata for diagnostics.
Repository-based Podman starts stay inhibited until the host can independently
verify the repository used to acquire the image.

Keep the individual workload binding for launch admission, placement, recovery
and Activity. Two containers from one repository share a policy and retain
separate workload records. Version the policy and backup formats before
migrating saved per-container rules. Preview the broader scope, require
confirmation and surface conflicts when existing rules for one repository
differ. Preserve the previous confirmed configuration for rollback.

A bridge interface is useful for independent observation. In the rootful trials the veth appeared between create and start. Installing a filter after the first connection blocked the next attempt but could do nothing about the initial SYN. Rootless forwarding also loses the original socket identity before the host's ordinary output chain can classify it. A UID, forwarding process, container address, interface name or engine alone cannot bind a policy.

## Packet paths

The paths below are for sockets opened by the workload. The hook precedes the bridge or user-space forwarding step in the tested configurations. Destination means the address visible at that hook. Namespace-local rewriting, embedded DNS and proxies require separate validation.

```text
Docker rootful                    Podman rootful
socket → cgroup egress            socket → cgroup egress
  → veth → Docker bridge            → veth → Netavark bridge
    ├─ host → INPUT                    ├─ host → INPUT
    ├─ sibling → bridge peer           ├─ sibling → bridge peer
    └─ FORWARD → possible SNAT         └─ FORWARD → possible SNAT

Docker rootless
socket → cgroup egress → veth → bridge inside RootlessKit
  ├─ same bridge → peer
  └─ forwarded → tap → slirp4netns → helper socket → host / routed destination

Podman rootless
socket → cgroup egress → tap → pasta or slirp4netns
  └─ helper socket → host / exposed peer / routed destination
```

A host-bound destination may be unavailable or remapped by the helper. A shared network namespace can deliver local traffic without crossing a dedicated bridge interface. Host networking also lacks that interface. Forwarding rules alone miss local input and cannot assume all layer-two traffic crosses IP forwarding. The diagrams distinguish those paths from the routed destinations measured below. Direct host-service and sibling-service coverage remains for the implementation tests.

## Measurements

Debian 13, Linux 6.12.122+deb13-amd64, systemd 257.13, unified cgroups, bpftool 7.5.0 and nftables 1.1.3. Docker 26.1.5 used the systemd driver, containerd 1.7.24, runc 1.1.15 and iptables 1.8.11. Podman 5.4.2 used crun 1.21 and Netavark 1.14.0. Rootless helpers were RootlessKit 2.0.2, slirp4netns 1.2.1 and pasta from passt 2025-05-03.

Each pair used one unmodified image and one owner. The harness started each container, waited for its process to exit and issued a second explicit start of the same container. Side 0 allowed only the private pair, side 1 only the simulated public pair. The private pair was `10.211.0.2` and `fdab::2`. Documentation addresses `198.51.100.2` and `2001:db8::2` stood in for internet destinations. All four ended in the guest's separate receiver namespace. No public traffic was required.

The first TCP attempt targeted a denied address. Each client tried both pairs with TCP and UDP. The hook counted drops and allows independently per family and transport. A second counter at the destination counted SYNs and datagrams. Every successful run had zero denied arrivals, positive allowed counts, an acknowledgement for a split ClientHello and a UDP echo. A missing route or a failed allowed control invalidated a trial.

| Runtime and path | First start and second start of the same container | Guest host interface |
| --- | --- | --- |
| Docker bridge, rootful | Both policies, IPv4 and IPv6 | Separate veth after start |
| Podman Netavark bridge, rootful | Both policies, IPv4 and IPv6 with working forwarding | Separate veth after start |
| Docker RootlessKit, slirp4netns | Both policies, IPv4 and IPv6 with the helper routes below | Veth inside RootlessKit |
| Podman pasta | Both policies, IPv4 and IPv6 on the selected test link | No corresponding host veth |
| Podman slirp4netns | Both policies, IPv4 and IPv6 with IPv6 enabled | No corresponding host veth |

All 20 trials passed in the final run (five paths, two policies and two starts). Receiver vectors in private IPv4, public IPv4, private IPv6, public IPv6 order were `[1,1, 0,0, 1,1, 0,0]` and `[0,0, 1,1, 0,0, 1,1]`, with TCP followed by UDP for each destination. Denied TCP retransmissions incremented hook counts without increasing receiver counts. On both rootful bridges the delayed interface trial recorded one incoming SYN before attachment, then two drops at ingress and no increase at the receiver. The guest FORWARD counter stayed at one after attachment and OUTPUT stayed at zero. Each rootless path delivered both attempts through OUTPUT with zero FORWARD hits and no corresponding host veth.

The instrumented probe counts a known name in the first 256 bytes of an allowed packet. The client split the record before the name. The first SYN necessarily precedes it. This establishes visibility for that fixture only. A cgroup verdict cannot defer a packet for an arbitrary fragmented handshake. Keep name-based activation unavailable until [#139](https://github.com/atb00ker/palladium/issues/139) proves a bounded decision path that retains identity, handles unknown names and never treats DNS as authorization.

A separate [dual-stack relay measurement](../../scripts/research/container-firewall/relay-identity/README.md)
matched an intercepted TCP socket to its original endpoint and verified workload
using two kernel observations. Rejected trials reached no receiver. The
measurement used a private test namespace and serial admissions. It establishes
a candidate identity mechanism for #139. Container routing, concurrency,
fail-closed behavior and TLS decisions still require proof.

## Controls and failures

- Starting Docker first left the guest's IPv4 FORWARD policy at DROP. Netavark's independent nftables table could not make the Podman IPv4 positive control pass. A clean boot with Docker inactive restored both families. Starting Docker after Netavark left forwarding at ACCEPT in this guest, and the Podman pair passed again. Never change another engine's rules to make a test pass.
- The guest's RootlessKit namespace lost its IPv6 default route. After enabling Docker 26's IPv6 rules, restarting the user daemon and adding routes for just the two test IPv6 addresses in its helper namespace, replies worked in both families. Automatic pasta selection picked an interface with no test routes. Explicit selection of `pdroute` worked. An unreachable destination alone proves nothing about enforcement.
- The parent guards remained attached across a system Docker service restart. Fresh launches produced the same decisions. Additional launches gave the expected result with host networking, a shared Docker network namespace and a second internal bridge. Reusing the same name and IPv4 address with the opposite parent reversed the decision. These cases prove the chosen routed requests only. They do not prove all interfaces, local traffic or shared-resource isolation.
- A rootful Podman pod with a shared network namespace and separate cgroup parents (`--share=net --share-parent=false`) passed both policies on first start. The pod required catatonit for the runtime’s infra process. The default shared parent remains unverified.
- Admission rejected a missing hook and a different slice's hook before launch. The receiver and guards were recreated manually after reboot. Neither automatic boot protection nor a race-free production launch interlock has been established.

## Podman acquisition evidence

An isolated Podman 5.4.2 trial fetched a synthetic OCI image from a TLS registry
and checked the manifest, configuration and layers before import. Podman
preserved the manifest and configuration digests in the rootful and rootless
test stores. A separate trial used the conventional rootless store and
verified an empty guard and the exact stopped workload after import.

The debug-only guarded create can pin a version 1 acquisition record from the
trusted host acquisition process. The root-owned plan names the SHA-256 of that
record. The record names one canonical repository, engine owner and instance,
manifest digest, full image ID and the digest of the separate image approval.
The controller checks both the plan and record before create and during stopped
readback. This binds the evidence to the existing plan, intent and receipt.

The debug host-root `research-verify-podman-acquisition UID INSTANCE REPOSITORY`
operation checks the root-protected origin documents and their binding to the
initial approval. The host acquisition fixture fetches those documents over
HTTPS and stages them for the owner. The verifier checks their exact digests
against the image in the pinned Podman store before writing the record. The
administrator adds the record digest to the plan before requesting guarded
creation. Staged evidence or an existing record without a matching plan digest
prevents creation. Legacy plans with no evidence can omit the record.

The record establishes that the named origin serves the verified content and
the selected store holds the same image. It does not establish where a local
image was acquired. Podman repository policy selection and startup remain
inhibited. The record does not take the place of a confirmed rule, trusted
acquisition history or fresh recovery approval.
Reboot restore checks guard and image continuity under its existing approval.
It does not recheck or renew the original acquisition record.

For the rootful experiment, a protected `CONTAINER_ID.podman-acquisition.json`
record in the restore directory binds the repository, full image ID and manifest
digest to the persistent approval for that stopped workload. The debug
`podman-verify-stopped-acquisition CONTAINER_ID` command checks the empty guard
and sealed baseline. It reads the local CLI and pinned Podman API twice and
compares the image and stopped container manifest identity to that record.
The debug `podman-publish-stopped-acquisition CONTAINER_ID` command reads the
protected origin authority, manifest and config staged by the host fixture. It
checks the exact digests and publishes the acquisition record after the same
two stopped observations. In a debug build, the dedicated owner-stop service
can use that record for a single guarded launch. The supervisor checks the
stopped workload and its stored manifest twice before binding the exact receipt
to the new launch attempt. Create and start recheck the protected receipt and
the confirmed local policy without querying Podman from a runtime callback.
The historical attempt can still identify and stop its original workload if
the receipt is later lost. This experiment leaves release builds and cross-boot
restart authorization gated.

## Preconditions and recovery

1. Require a trusted host administrator, a trusted runtime and, for delegated rootless placement, a trusted runtime owner. Treat workload code as untrusted. Refuse privileged workloads, mutable placement, transferred sockets and unverified network or process paths until separately contained. The proof covers ordinary TCP and UDP sockets only.
2. Resolve a stable binding scoped by engine, owner and deployment. Bind the live incarnation and a fresh parent identity. Preinstall a restrictive guard, verify the expected attachment and policy generation, and require the runtime to enforce placement before start, exec or automatic restart. Hold or refuse the launch if ordering or identity is uncertain. An already-running workload cannot gain a first-packet guarantee retrospectively.
3. Keep the last confirmed guard pinned and attached across controller loss. Pinning a program alone does not preserve a deleted cgroup or survive reboot. Gate restarts on restored containment, keep unknown replacements offline and report the reason. Drain the previous incarnation before retiring its guard. If containment is lost, stop the affected managed workload through its trusted supervisor and revalidate before releasing it.
4. Production activation stays unavailable on paths without this external guarantee. Preserve unrelated workloads and runtime-owned networking. Leave [inventory](https://github.com/atb00ker/palladium/issues/136), [rootful enforcement](https://github.com/atb00ker/palladium/issues/138) and [rootless enforcement](https://github.com/atb00ker/palladium/issues/137) open until their own lifecycle and failure tests pass.
