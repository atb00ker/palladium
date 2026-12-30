# Linux container egress guard

The Linux adapter in `packages/firewall-guard` implements the preinstalled parent guard from [ADR 002](adr/002-container-enforcement.md). It is a library for a trusted host supervisor. The firewall service, inventory and client API have no new privileges or launch controls. Restrictive container activation stays unavailable there.

## Isolation contract

The supervisor owns the runtime connection, verified deployment and container identity, owner, launch configuration and restart policy. It must control every start, exec, replacement and service restart. A delegated rootless runtime owner must be trusted. The supervisor must refuse privileged containers, shared or mutable placement, transferred sockets and unsupported network paths. A running inventory entry cannot establish these guarantees.

1. Reserve a fresh, unpredictable 16-byte nonce for one container incarnation. Create the empty systemd slice named by `Guard::slice` in the system manager or the verified owner's user manager. Create the stopped container with that parent. Keep automatic start disabled.
2. Build a `Binding` with that nonce, engine, owner UID, verified inventory target, full runtime container ID and the confirmed nonzero policy generation. Use a new nonce and parent on replacement. Persist the binding and policy in supervisor-owned state before admitting the workload.
3. Call `Guard::new` and `install`. A successful install attaches a dedicated cgroup v2 egress program and pins its program and maps. The dual-stack longest-prefix table has independent family defaults and a limit of 256 address or CIDR entries. The kernel freezes the table before attachment. A hostname or malformed entry rejects the whole policy.
4. Call `admit` before each explicit start. Hold the returned object across the trusted runtime's placement operation. The advisory cgroup lock serializes cooperating guard calls. Only the supervisor can guarantee actual runtime placement, prevent other launches and keep the parent alive. Never forward a user-supplied command or use an admission result as a reusable grant.
5. Call `verify` to reconcile a running workload. An unexpected program, hook, parent, policy or owner blocks further admission. On uncertainty, inhibit starts and stop the managed workload through its trusted supervisor. Preserve the pins for diagnosis. An unclaimed new parent is required after a failed partial installation.
6. To retire a guard, inhibit starts, drain the workload and all its sockets, then call `retire`. It checks the attachment again and refuses a populated parent or remaining child cgroups. It detaches only the bound program and removes only its own three pins and directory. Retire the now-empty slice separately.

The adapter opens the derived cgroup path without following symlinks, holds its directory descriptor and passes that descriptor to fixed `bpftool` commands. It checks the parent again after inspecting the kernel. A pin name binds the assignment, inode and canonical policy. Readback compares the actual direct hook, program and map IDs, frozen flag and every prefix and action. The boot-local pin directory must belong to root with mode `0700`. The host must provide trusted root-owned tools and BPF object. Policy entries travel over a private pipe. Counters aggregate only allow and drop counts by IP family and transport.

The guard supports ordinary outbound TCP and UDP with direct IPv4 or IPv6 headers. IPv6 neighbour solicitations and advertisements are limited to hop limit 255, code zero and the basic or Ethernet link-layer format. Other unsupported packet forms drop at this hook. The supervisor must prohibit raw sockets and network capabilities. The test workloads drop all capabilities and use no published ports. These results cover the destinations seen at cgroup egress. They do not prove containment for arbitrary interfaces, raw sockets, helper remapping, host or sibling services, incoming service replies or automated lifecycle events. Reboot destroys pins and cgroups. Boot ordering, controller recovery, live policy replacement and safe workload admission remain open under [#137](https://github.com/atb00ker/palladium/issues/137) and [#138](https://github.com/atb00ker/palladium/issues/138). Name inspection is tracked in [#139](https://github.com/atb00ker/palladium/issues/139).

## Reproduce the isolated test

Use the [ADR 002 QEMU fixture](../scripts/research/container-firewall/README.md) with its pinned image, systemd cgroups and four local image stores. Build the adapter test and its kernel program on a compatible Linux x86-64 system with the workspace toolchain, Clang 19, Linux UAPI and libbpf headers. Use a fresh Cargo target directory.

```sh
cargo test --locked -p palladium-firewall-guard
cp "$(find target/debug/deps -name 'guest-*' -type f -executable)" driver
clang-19 -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
  -c packages/firewall-guard/egress.c -o egress.o
```

Copy `driver`, `egress.o`, `scripts/tests/container-guard.py` and `scripts/research/container-firewall` into the guest, preserving their paths. Use the root of that directory as the working directory. The ignored Rust test is a fixture driver exclusively for this disposable VM.

Set up the Podman phase from ADR 002 with both Docker daemons inactive. After loading the images and creating the Podman network, run these commands in place of its measurement steps.

```sh
sudo install -D -m644 egress.o /usr/lib/palladium/egress.o
sudo install -m755 driver /usr/lib/palladium/driver
sudo mkdir -m700 /sys/fs/bpf/palladium
(cd scripts/research/container-firewall && ./prepare.sh --disposable-guest --receiver-only)
python3 scripts/research/container-firewall/measure.py init
python3 scripts/tests/container-guard.py podman
python3 scripts/tests/container-guard.py pasta
python3 scripts/tests/container-guard.py slirp4netns
```

Start the Docker daemons and configure the two Docker networks in the Docker phase. Check the RootlessKit IPv6 routes as described in the fixture before testing.

```sh
python3 scripts/tests/container-guard.py docker
python3 scripts/tests/container-guard.py rootlesskit
```

The client on side 0 uses Only These Sites for `10.211.0.0/24` and `fdab::2`. Side 1 uses Everything Except These Sites with the same entries. Each starts with a denied SYN. The harness requires independent TCP and UDP allow and drop counters on both IP families, replies for every allowed destination and zero denied arrivals in the receiver namespace. It repeats after an explicit restart of each container. Missing guards, duplicate installation, stale generation and retirement during admission must all fail. Discard the VM after the run.

## Observed results

The Debian 13 guest from ADR 002 passed 20 trials with this guard, two policies and two starts each on rootful Podman Netavark, rootless Podman pasta and slirp4netns, rootful Docker bridge and rootless Docker RootlessKit. The Docker helper required the two IPv6 routes from the fixture. The guard saw both allows and drops for each family and transport. The receiver saw one SYN and one datagram per allowed destination and zero denied arrivals. A prior build that dropped IPv6 neighbour discovery failed the Docker positive control.

Two additional manual checks used disposable slices. A running sleep service prevented retirement and the guard remained verifiable until the service drained. Stopping and recreating an empty user slice under the same name changed its inode and both verification and admission failed. These checks cover one rootless owner and explicit starts under test control.

## Experimental redundant guard

A disposable supervisor can explicitly select `Guard::new_redundant` for a fresh parent. The mode attaches two multi egress hooks. The direct hook applies the same address rules as the original guard. The dispatcher enters a separate copy of the policy through a private, one-entry program array and drops the packet if the tail call fails. Each copy owns a separate frozen prefix map and counters. The guard checks both policy maps, the exact slot target, disjoint IDs within each object type and both hooks before any admission. The original constructor and pin format continue to serve the regular guard. The two profiles refuse to adopt each other's pins.

The supervisor must inhibit starts and drain the workload and sockets before retirement. Retirement verifies the complete guard and detaches the dispatcher first. It verifies the remaining direct hook and rechecks that the parent is empty before detaching the direct hook. Keep a partially installed or retired parent inhibited and preserve its pins and any remaining protection for reconciliation. The experimental mode has no automatic activation or policy-change operation.

Use the same QEMU guest as above. Build and install the extra dispatcher object alongside `egress.o`.

```sh
clang-19 -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
  -c packages/firewall-guard/dispatcher.c -o dispatcher.o
sudo install -m644 dispatcher.o /usr/lib/palladium/dispatcher.o
```

The ignored `redundant_host_guard` driver uses the existing `PD_GUARD_*` fixture inputs and requires the disposable QEMU guest marker. Run it explicitly with `driver --ignored --nocapture --exact redundant_host_guard` so the admission handshake reaches the test controller. It supports `install`, `admit`, `verify` and `retire`. Use `reject` after removing a hook or clearing or replacing the slot to require refusal of verification, admission and retirement. Use `reject-retire` while the intact guard's parent is occupied to require that retirement fails and verification still succeeds. The test controller must own all placement and deliberately faulted resources.
