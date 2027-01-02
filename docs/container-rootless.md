# Rootless Container Launch Admission

`palladium-rootless` binds an explicitly armed rootless Docker or Podman
container to its preinstalled host egress guard. The root verifier authorizes
the create and start boundaries over a Unix socket. The wrapper runs the
engine's OCI runtime under the delegated owner. The container runs its
ordinary image and workload command.

## Trust and Lifecycle

Use a trusted local administrator, a trusted delegated runtime owner and a
dedicated managed runtime configuration. The owner controls the
RootlessKit or Podman runtime, its network helpers, and its mount view.
Keep alternate start paths, automatic restarts, exec and descriptor transfer
outside the managed lifecycle. The root verifier checks the installed wrapper
executable and kernel peer UID and PID. Each receive checks the credentials
and accepts only the expected message types. Descriptor passing and truncated
packets fail admission. The verifier closes the connection after its terminal
reply and discards unread packets. The delegated owner runs the OCI runtime
and workload.

The operator reserves a fresh nonce and creates the dedicated slice named
`palladium<32-lowercase-hex-digits>.slice` in the selected owner's user systemd
manager. Create the stopped container with that parent, the selected managed
runtime, all capabilities dropped, and `no-new-privileges`. Use private IPC,
a dedicated network namespace, and `--cgroups=no-conmon` on Podman. Set its
restart policy to `no` and use the exact full container ID.

Put the root-created assignment at
`/run/palladium-rootless/assignments/<owner-uid>-<full-container-id>.json` with
root ownership and mode `0600`. The record includes `engine`, `owner_uid`,
`home`, `target`, `container_id`, `nonce`, `generation`, and `rule`. Use a
verified inventory target of kind `container`, a 16-byte nonce encoded as a
JSON byte array, and the confirmed nonzero policy generation. The parent,
owner, engine, target, ID, policy and nonce are bound by the shared guard.

The supervisor serializes assignment changes and admission for each container.
Quiesce starts and disarm the old assignment before editing or replacing its
file. The verifier locks the assignment it reads and securely reopens the
root-only path before authorizing create, publishing the start permit, or
authorizing start. The current file must match both the locked file identity
and its content digest.

1. `install <owner-uid> <full-container-id>` installs that guard on the empty
   parent. Installation and admission verify the actual attachment and policy
   through the [shared guard](container-guard.md).
2. `arm <owner-uid> <full-container-id>` verifies the live owner broker and
   writes a boot-local, 120-second single-use permit for that broker's current
   incarnation. The wrapper consumes it before creating the OCI init.
   The verifier holds the verified parent through create and checks the
   created PID, user namespace, cgroup, network namespace, OCI bundle and
   runtime identity before issuing its start permit. For Podman, the broker
   keeps the original guard locked and verifies its program on the prepared
   child before acknowledging creation.
3. Start consumes the permit before it can return approval. The verifier
   checks the same immutable assignment and bundle and the current guard,
   PID, cgroup and namespace identities. For Podman, both approval steps
   check that Palladium's egress program is effective on the exact init
   cgroup. A subsequent restart needs an explicit new arm after the
   previous instance has drained.
4. `disarm <owner-uid> <full-container-id>` removes unused permits. After
   stopping and removing the workload, use `retire <owner-uid>
   <full-container-id>` to detach the verified and drained guard, then stop
   the dedicated slice. Controller failure leaves the attachment in place.
   Inspect and recover through the trusted owner if a failure leaves a
   stopped OCI init or an unused permit.

The verifier covers Docker's RootlessKit copy-up layout and Podman's local
overlay layout under a local `/home` account. It checks generated runtime
mounts, the private network namespace, the fixed OCI runtime executable and
the expected Docker network hook. The created namespace must have no other
workload process. Podman's root-owned pasta or slirp4netns helper may already
be present under the selected owner. Shared and host namespaces, additional
bind mounts, privileged configurations, arbitrary OCI arguments and changed
runtime identities fail admission. The guard makes address and CIDR
decisions. General workload peers, live guard changes, automated boot
recovery and local API activation have separate acceptance checks.

## Check a Confirmed Image Policy Before Arming

In the experimental manual broker, an assignment can include an
`image_policy` object with the configured `instance` and canonical
`repository`, such as `docker.io/atb00ker/palladium`. Keep the assignment's
`rule` identical to the confirmed address or CIDR rule in the local
firewall. The host administrator and engine owner must both be trusted.

Arming checks the exact stopped target through the selected owner's engine
socket, then verifies the confirmed rule. The create and start checks
recheck that rule before releasing their one-use permits. The engine's
existing placement, peer and guard checks still apply. The broker refuses
a disabled firewall, a pending change or a rule mismatch.

This option uses the existing manual broker for a dedicated runtime. It
does not make an inhibited enrollment startable or update a running
guard. Recovery can discard a stale permit without granting a new start.
Native acceptance is pending.

## Restart One Owner Broker

For experimental same-boot recovery, use the trusted supervisor to inhibit
starts for that owner, then stop and restart the owner's
`palladium-rootless serve <owner-uid>` process. Keep the engine running and
the assignment and dedicated cgroup guard in place. Running workloads
continue under their attached policy.

The broker holds a private per-owner lifetime lock in
`/run/palladium-rootless/<owner-uid>.lock` and records its fresh incarnation and
socket identity there. Leave this lock file in place between restarts. A new
broker reclaims an existing socket only when it matches the trusted record and
a nonblocking probe confirms the listener is gone. It prepares the replacement
socket in the root-only assignment directory and publishes it exclusively
after recording its identity. A failure before publication can leave a private
staging socket. Keep starts inhibited and have the supervisor reconcile any
unexpected resources while the broker is stopped.

A permit issued by the previous broker cannot authorize either half of a
launch. Keep starts inhibited and have the trusted owner clean up any
incomplete runtime create before checking recovery. Keep the engine, user
session and network helper in place throughout this procedure.

Install the matching `palladium-inventory` binary at
`/usr/bin/palladium-inventory`. Configure its [rootless inventory
instance](container-inventory.md#choose-local-endpoints) for the owner's
conventional engine socket and bind the exact full container ID. The
assignment's target must match that binding's opaque inventory target.

```sh
sudo /usr/lib/palladium/palladium-rootless recover "$OWNER_UID" "$CONTAINER_ID" "$INSTANCE"
```

Recovery checks the selected owner's active broker, the exact stopped
inventory binding, and the original guard on its empty cgroup. It can remove
one permit from an earlier broker in the same boot if the assignment
matches. For Docker, a saved permit must also match the current daemon and
socket identities. A permit from the active broker, a changed assignment or
an ambiguous permit state requires operator inspection. The command keeps
the guard attached and writes no approval. Other owners' brokers, permits
and guards are independent.

After recovery succeeds, explicitly `arm` the stopped container before
allowing a managed start. Create and start repeat their ordinary placement
and isolation checks. If recovery fails, keep starts inhibited and inspect
the owner runtime, the assignment and the guard. The stopped observation
cannot establish continuity when an engine, helper or user manager has
been replaced. Reboot and logout require separate recovery procedures.

When replacing a version whose broker did not record its socket identity,
inhibit starts, stop that broker and use the existing operator-controlled
stale socket cleanup once. Verify that the old listener has exited before
removing its socket. Disarm earlier permits before using the new broker.

## Shipping Status

Separate disposable Debian 13 guest runs verified opposite IPv4 and IPv6
first-send policies for two independent owners with each of Podman/pasta,
Podman/slirp4netns and Docker/RootlessKit. Generated Podman networking can
still refuse a launch when it observes an unexpected task in the workload
namespace. Live helper replacement and startup ordering across reboot or
upgrade still need acceptance coverage before distribution or default
activation. A host supervisor must own configuration, recovery and admission
for every managed runtime.

## Experimental Podman Enrollment With Starts Inhibited

The [managed Podman fixture](../scripts/research/container-firewall/README.md#test-the-inhibited-podman-metadata-controller)
checks one stopped workload under a trusted host supervisor. Its version 2
controller installs and verifies an empty guard before recording a receipt.
The experimental recovery commands keep starts inhibited. This workflow
requires the dedicated managed profile and protected records described in
the fixture.

## Experimental Docker Enrollment With Starts Inhibited

An administrator can install a guard on one empty parent for a never-started
rootless Docker container. This opt-in command issues no permit, starts no
service and reports no active coverage to the local API. Podman enrollment,
managed launches and automatic recovery remain unsupported. The manual
broker above remains separate.

Use a fresh dedicated owner and keep all runtime operations quiescent.
The administrator and delegated owner must both be trusted. Exclude alternate
start paths, automatic restarts, exec and descriptor transfer. The controller
observes the selected owner runtime at specific points. It cannot stop
independent clients from making requests or guarantee continuity afterwards.

The stopped runtime measurements used Debian 13 Docker package
`26.1.5+dfsg1-9+deb13u1+b1`. The command checks the following profile.

- Install separate root-owned, single-link, mode `0755` copies of the same
  executable at `/usr/lib/palladium/palladium-rootless` and
  `/usr/lib/palladium/palladium-rootless-managed`. The managed copy refuses
  OCI create and start before broker contact, even without enrollment state.
  Use the matching `/usr/bin/palladium-inventory`.
- Use a local account with home `/home/<user>`, the user systemd unit
  `palladium-managed-docker.service`, systemd cgroups v2, the Docker store
  `.local/share/docker` under that home and the managed executable as the
  direct runtime alias `palladium-managed`. Under `/run/user/<uid>`, use
  `docker.sock`, `docker.pid` and `palladium-managed-kit/child_pid`.
- Use a fresh parent as above. The only Docker container must be in
  `created` state with zero PID, the managed alias, one dedicated named
  local bridge, no mounts, published ports or health check, and the
  isolation settings above. Bind it by full ID in this owner's sole
  inventory instance, without Compose. Keep
  `/etc/palladium/firewall-inventory.json` root-owned and mode `0600`.
- Prepare the existing guard and runtime directories without starting a
  broker or staging a manual assignment. Create root-only mode `0700`
  directories `/etc/palladium/rootless-managed` and
  `/var/lib/palladium/rootless`. Put a root-owned mode `0600` file
  `<uid>.json` in the former. It contains `version` set to `1`, the inventory
  `instance`, `image_id` as 64 lowercase hex digits, the bridge name in
  `network` and the assignment object above in `plan`. Use the confirmed
  address or CIDR policy and its nonzero generation. Provisioning this
  file reserves the owner against manual broker and assignment operations.

For a fresh enrollment, set `version` to `2` to also record the observed
Docker identity. Include an `ipam` object with four canonical strings,
`ipv4_subnet`, `ipv4_gateway`, `ipv6_subnet` and `ipv6_gateway`. Each
gateway must be in its approved CIDR. Specify both gateways when creating
the bridge. Docker must report the default IPAM driver, empty options and
exactly those two subnet and gateway pairs in IPv4 then IPv6 order.

Run `/usr/lib/palladium/palladium-rootless enroll-inhibited <uid> <full-id> <instance>`
as host root. The command locks the owner and plan. It pins dockerd,
RootlessKit, the socket and parent, then checks the inventory and runtime
over peer-verified read requests. It syncs the versioned restart barrier
`/var/lib/palladium/rootless/<uid>.inhibited` before installing the guard.
It repeats the stopped checks and verifies the empty guarded parent.
Success leaves the barrier in place. A partial write, an existing record
or uncertainty blocks further enrollment. Preserve all records and pins
for inspection. No command clears or replaces a prior barrier.

Version 2 requires two matching observations before the write and one
after guard installation. The record binds the generation, a hash of the
exact approval file, the pinned store device and inode, and a digest of
the engine settings, runtime alias, bridge and selected container. It
keeps command arguments and environment values out of the record. The
device and inode alone cannot establish storage identity across boots.
Existing version 1 records remain valid for inhibition only. Neither
version supports migration or automatic resume.

In two Debian reboot experiments the bridge ID stayed the same while
its reported IPAM settings changed. The second showed that Docker omitted
both gateways before reboot and reported the first host in each subnet
afterwards. With explicit gateways in the third experiment all 14 recorded
identity fields matched across boots. Starts stayed inhibited throughout.
The experiment restarted the owner daemon without reinstalling a guard
or launching a container.

### Restore an Empty Docker Guard After Reboot

For a prior-boot version 2 enrollment, a host administrator can explicitly
reinstall only the empty guard. Use the same binaries, account, Docker
store and untouched approval, inventory and barrier files. Keep starts
inhibited. Prepare the host runtime directories and the dedicated empty
slice again. Start only the owner's original Docker daemon, leaving the
bridge and never-started container intact.

Run `/usr/lib/palladium/palladium-rootless restore-inhibited <uid> <full-id> <instance>`
as host root. The command needs a different boot, matching stopped
observations and an exact reconstruction of the protected barrier. It
keeps the original boot and parent identifiers as historical evidence and
pins the current parent separately. The barrier records the approved intent
before attachment. It cannot prove the previous installation completed.

Before attempting installation the command exclusively creates
`/run/palladium-rootless/<uid>.restore-attempt`. Preserve the directory and
file for the rest of the boot. Even an incomplete marker blocks another
attempt. An occupied cgroup, existing pins or a failed readback can leave
an attempt or partial guard in place. Keep starts inhibited and inspect
the records and pins. Success verifies an empty guarded parent only.
It issues no permit, starts no broker and leaves the barrier unchanged.

### Additional Host Supervision Requirements

A future service must serialize admission, recovery and guard retirement.
It must verify the live identities above and require equivalent evidence
for Podman, including the selected listener and owner namespace.
The firewall daemon owns trial rollback. A private inventory pause must
invalidate the old binding and roll back any affected trial before the
daemon acknowledges it. Advancing the watcher generation and taking a
fresh snapshot can establish a new inventory binding only. Neither step
changes the confirmed policy generation, clears the barrier or prevents
independent engine clients from making requests.

The host supervisor owns containment and cleanup. On uncertainty, inhibit
starts and preserve existing pins and records for inspection. If containment
is lost, stop the affected workload through its trusted runtime. Verify that
its processes have exited and its sockets have closed before retiring its
guard. Reboot destroys cgroups and pins. Reacquire live identities and
require explicit operator review before fresh enrollment.

### Enrollment Acceptance Checks for Both Engines

| Case | Required observation |
| --- | --- |
| Fresh enrollment | The exact empty parent has the approved guard. A start is refused and no packet arrives. |
| Interrupted installation, broker restart or reboot | Starts stay inhibited without a live service, with a partial record and after service recovery. |
| Changed owner, engine, helper, assignment or guard | Refuse reconciliation. Preserve unrelated owners, guards and traffic. |
| Inventory pause and resume | The trial rolls back, the old binding stays stale and the fresh binding grants no launch. |

## Disposable Guest Proof

Use the prepared [ADR 002 guest](../scripts/research/container-firewall/README.md).
It needs the shared guard object and pin directory, the test image, the
isolated `pd131` receiver namespace and rootless network preparation. Build
and copy the binary into that guest.

```sh
cargo build --locked -p palladium-rootless
```

For a guest whose delegated owner is UID 1000, install the binary and start a
temporary host verifier.

```sh
sudo install -m755 palladium-rootless /usr/lib/palladium/palladium-rootless
sudo install -d -m755 /run/palladium-rootless
sudo install -d -m700 /run/palladium-rootless/assignments
sudo systemd-run --unit=pd137-private-broker \
  /usr/lib/palladium/palladium-rootless serve 1000
```

For the Docker test, register the runtime `pd137-gate` with path
`/usr/lib/palladium/palladium-rootless` in the UID 1000 rootless daemon's
configuration. Restart that user's rootless daemon after creating the socket
directory so RootlessKit exposes its copy-up alias. The fixture selects
Podman's runtime directly. If restarting RootlessKit removed the IPv6 routes
in the prepared guest, reapply the two receiver host routes from the ADR 002
guest instructions before testing. Run each case separately.

```sh
python3 scripts/tests/container-rootless.py pasta
python3 scripts/tests/container-rootless.py slirp4netns
python3 scripts/tests/container-rootless.py rootlesskit
```

The fixture uses TCP and UDP on ports 29131 and 29132. For two same-owner
siblings it checks opposite private and public decisions in IPv4 and IPv6
against both guard and receiver counters. It also checks missing and stale
permits, a restart without approval before explicitly rearming, and a
same-name replacement without its own assignment. The addresses are routed
to the guest's isolated receiver. A same-owner host application probes all
endpoints outside the guarded slices. The fixture removes its containers,
slices, assignments, pins and receiver state. Stop the test verifier and wait
for it to exit before removing its fixture socket and lock at
`/run/palladium-rootless/1000.sock` and
`/run/palladium-rootless/1000.lock` when dismantling the test. Restore the
original rootless daemon configuration if the fixture added a runtime entry.

## Two Podman Owners

Use the [ADR 002 disposable QEMU guest](../scripts/research/container-firewall/README.md)
with Podman, pasta, systemd user managers, cgroup v2, bpffs and its pinned Python
image. Use a local `/home` account with subordinate IDs. Load the image in that
account's rootless Podman store and start its socket with
`systemctl --user start podman.socket`. Run before the single-owner preparations
above. The fixture reserves `pd137owner` (UID 1137), `pdroute`, the rootless broker
paths and the shared guard pin directory. These must be free.

Build `palladium-rootless` as above and compile `egress.o` using the
[shared guard instructions](container-guard.md#reproduce-the-isolated-test). Copy
`target/debug/palladium-rootless` and `egress.o` to the guest directory containing
`scripts/research/container-firewall`. Run as the existing ordinary account
from that directory.

```sh
sudo python3 -B scripts/research/container-firewall/rootless-owners.py \
  --disposable-guest --owner "$(id -un)" \
  --wrapper ./palladium-rootless --guard ./egress.o
```

The fixture creates a temporary second owner with separate subordinate IDs,
Podman storage, user manager, socket and cgroup. Both owners launch the same
container name and image under separate brokers with opposite address rules.
On Debian 13 with Linux 6.12.122, one owner reached only the private IPv4 and IPv6 destinations from its first send,
and the other reached only the documentation IPv4 and IPv6 destinations. Both
results covered TCP and UDP. The isolated receiver observed zero packets at the
denied endpoints. Each launch left the other owner's guard and receiver counts unchanged.
Both brokers closed the cross-owner probes without replying, and an armed owner
could start even after the other owner's same-name unarmed launch was refused. Ordinary host processes
and an unmanaged container reached every test endpoint. One repetition refused
the second owner's authorized launch during placement verification. The fixture
reports a failed trial if either authorized launch is refused.

The fixture removes its temporary user, containers, slices, brokers, guard pins
and receiver. It compares existing Podman workloads and the original owner's
Docker service state before and after the run.

### Podman Namespace Membership

In the Debian 13 recovery fixture, Palladium intermittently refused a
rootless Podman 5.4.2 launch with pasta when the broker found the owner's
`podman start` process in the workload network namespace. The refusal
occurred under both owner brokers. Two runs under default scheduling
completed reconciliation and first-packet IPv4 and IPv6 TCP and UDP
checks. The diagnostic build kept the existing admission decisions.

Setting `GOMAXPROCS=1` for the isolated fixture's `podman start` reproduced
the refusal. The process leader was the only matching task in both
samples, taken 75 milliseconds apart. Its wait channel indicated a futex,
and all eight other tasks were outside the workload namespace. This
supports the explanation that the namespace helper returns from a locked
Go thread and Go parks it if it is the initial OS thread
([Podman namespace creation][podman-netns], [Go thread exit][go-thread-exit]).

A candidate runtime fix creates the namespace in a short-lived subprocess
and reaps it before OCI create. A bounded readiness check can only help if
an unexpected member leaves before admission. A persistent unexpected
member must still fail admission. Prove create and start with the same
exact namespace and attached guard, and repeat the two-owner first-packet
and denied-member controls.

A separate Podman 5.4.2 experiment supplied the namespace through
`--network=ns:<path>`. The short-lived creator exited before OCI create.
The stopped workload and OCI spec named the same path. The runtime view
and paused init matched the namespace handle held by root. A separately
supervised pasta helper owned the namespace TAP with port forwarding
disabled. The isolated receiver observed IPv4 and IPv6 TCP and UDP, and
the paths disappeared
when the helper exited. The fixture used a diagnostic runtime. Before
Palladium can admit this network mode, it needs an owner-bound reservation
and proof that the same namespace, helper, init and guard still match at
both OCI phases.

The installed-wrapper fixture also held a guarded stopped init and verified
that the packaged pasta helper created its TAP and both address-family
routes. Reaping the helper removed the TAP and routes while the init
remained stopped and guarded.

A follow-up on the same Podman release sampled the pinned API service
leader before and after the compatibility inventory reads. The leader
started in the host network namespace, then stayed in the reserved
namespace after the reads. The fixture refused before submitting an OCI
request. End-to-end support for this launch path requires a repeatable
inventory read that preserves the empty reservation and supplies the
required identity and state evidence.

Threads in one process can belong to different network namespaces.
After OCI create and before start, the verifier checks each visible
`/proc/<pid>/task/<tid>/ns/net`. Podman requires a single-threaded
init. Docker's stopped init can have multiple threads. Each must share
the leader's network and user namespaces, exact cgroup and pinned
executable identity. The executable must also match across both checks.
A separate Docker process cannot share the namespace.
A missing task directory or leader entry blocks admission unless the
verifier can confirm that the group exited. The scan is a snapshot.
The trusted supervisor must keep membership stable during admission.

[podman-netns]: https://github.com/podman-container-tools/podman/blob/v5.4.2/vendor/github.com/containers/common/pkg/netns/netns_linux.go#L223-L257
[go-thread-exit]: https://github.com/golang/go/blob/go1.24.4/src/runtime/proc.go#L1901-L1923

### Diagnose a Stopped Rootless Podman Binding

Run the diagnostic as host root for a direct Podman 5.4.2 service bound to
`/run/user/<uid>/podman/podman.sock`. Use the host PID of the Podman process
that opened the listener. For a direct systemd service, get it from
`systemctl show --property=MainPID --value "$direct_podman_unit"`. Use the
UID and GID the service runs with, and the instance name, opaque target and
full container ID from the protected inventory binding.

```sh
palladium-inventory --diagnose-rootless-podman-stopped \
  "$owner_uid" "$owner_gid" "$listener_pid" "$instance" "$target" "$container_id"
```

Exit status `0` confirms that the named binding matched the sole native
list row for a stopped, non-pod, non-Compose container in `created` state
with PID zero. Any other status indicates refusal. The command prints no
inventory data. Podman's sync list can reconcile its stored state and emit
an event. Use this status only for stopped-binding diagnostics.

### Namespace Construction Probe

Build the ignored probe with `cargo test --locked -p palladium-rootless --no-run`.
Copy the printed `palladium_rootless` test executable to a disposable
Debian QEMU guest with Podman and util-linux `lsns` that supports the
`ONS` column. In the ordinary fixture owner's terminal, start a keeper
and record its printed host PID. Keep that terminal open until the probe
exits.

```sh
podman unshare unshare --mount --propagation private -- \
  /usr/bin/sh -c 'printf "%s\n" "$$"; exec /usr/bin/cat'
```

As guest root, create `/run/palladium-rootless` with owner root and mode
`0755` if it is absent. Create the root-owned regular file
`/run/palladium-rootless/netns-diagnostic.json` with mode `0600`. Write a
JSON object with the owner's numeric host `uid` and `gid` and the printed
`keeper` PID. After running the copied test executable, remove the opt-in
file and close the keeper's terminal.

```sh
./palladium-rootless-test --ignored --nocapture --exact \
  linux::netns_probe::namespace_by_construction
```

The probe checks the creator's mapped credentials, host mount and cgroup
placement and namespace membership. It compares the namespace owner
reported by `lsns` to the pinned keeper user namespace, reaps the creator
and verifies the retained network FD still names an empty namespace. This
is a controlled construction test. It confers no admission authority.

### Namespace Presentation Probe

Use the same keeper and root-private opt-in in the disposable QEMU guest.
Copy the `netns-presenter` test executable printed by the Cargo build to
`/usr/lib/palladium/netns-diagnostic-presenter` as guest root, with
owner and group `root` and mode `0700`. Create the root-owned
`/run/palladium-rootless/netns` directory with mode `0755` before starting
the keeper. The probe allocates a fresh token and placeholder after the
keeper is running. It verifies that the existing private mount view sees
the exact new placeholder before authorizing any mount.

```sh
./palladium-rootless-test --ignored --nocapture --exact \
  linux::netns_probe::present::present_retained_namespace
```

The probe reaps the creator before handing the retained network FD to a
single-threaded helper. The supervisor checks the mapped host IDs before
the helper enters the pinned private mount namespace. It checks the IDs
and exact bind operands again before allowing the mount. The helper
executes no program in the owner mount view. The supervisor checks that
the owner path still names the exact empty namespace after the helper
exits and that the host placeholder is unchanged. It then verifies that
the token cannot be reserved twice and binds it once to a synthetic
Podman subject. A substituted container ID fails the check. This fixture
does not create or start a Podman container. Stop the keeper to drop the
private mount before removing the unused token directory, helper and
opt-in file.

The separate ignored `bind_stopped_podman_namespace` probe uses a stock
`podman unshare` keeper. It requires the held host and owner placeholder
mounts to have distinct mount IDs and exactly matching `shared:N` and
`master:N` mountinfo tags, respectively. Linux then propagates mounts
from the host group to the owner mount. The owner mount has no shared
peer group. The probe rechecks this relationship before authorizing the
bind and during the final verification. Its disposable guest driver
checks that fresh owner invocations resolve the same user,
mount and retained network namespaces. It creates a stopped container
from the pinned local image with `--network=ns:<path>` and checks the full
ID, requested path and zero init PID. The probe runs the owner-scoped
inventory stopped verifier before it binds the reservation to that real
instance, target and container ID. The driver also checks the unchanged
host placeholder and confirms the other owner's view and container list
are unaffected. The container stays stopped throughout the fixture.
Use the [offline QEMU driver](../scripts/research/container-firewall/README.md#verify-a-stopped-rootless-podman-reservation)
to reproduce the full observation.

### Reservation Boundary

The tested reservation primitives cover the Podman 5.4.2 experiment. A
trusted host supervisor reserves a fresh nonce and a root-owned
`/run/palladium-rootless/netns/<uid>/<nonce>/net` placeholder before
Podman assigns the full container ID. Root-owned directories with mode
`0755` and a `0444` placeholder keep the path traversable by the mapped
owner. An exclusive token directory and retained FDs prevent a second
allocation from adopting that path. Bind the token once, after verifying
the exact stopped Podman instance, target, ID and current assignment.

Any future activation still requires the live supervisor, verified keeper,
retained namespace, exact owner and OCI paths, supervised pasta helper
and attached guard. A broker change can make a ticket stale while those
resources remain intact. Reconcile only with starts inhibited after
checking the original live supervisor, the stopped binding and the
guard. Loss of the supervisor, logout, reboot or a replaced resource
requires explicit inspection and draining before fresh enrollment.
Keep the guard attached and preserve ambiguous resources for inspection.
Paths and inode numbers cannot restore the lost authority. The reservation
tests issue no approval and have no production entry point.

## Two Docker Owners

Use the same disposable QEMU guest before the single-owner or Podman fixture
preparation. Install a matching Moby `dockerd-rootless.sh`, Docker client and
daemon, RootlessKit, slirp4netns, runc and the subordinate-ID helpers. Use a
logged-in `/home` account with a systemd user manager and subordinate IDs.
Choose a fresh Docker owner whose `$HOME/.local/share/docker` path is absent,
and keep the account's ordinary `docker.service` and `docker.socket` inactive.
The fixture uses the conventional per-owner socket, exec and data paths.

Supply a local Docker archive containing the [pinned fixture image](../scripts/research/container-firewall/README.md).
The fixture loads the archive into each temporary store, requires the exact
image ID and runs with pulls disabled. It creates each store exclusively at
`$HOME/.local/share/docker` and refuses to reuse an existing store.

```sh
sudo python3 -B scripts/research/container-firewall/rootless-owners.py \
  --disposable-guest --engine docker --owner "$(id -un)" \
  --wrapper ./palladium-rootless --guard ./egress.o \
  --dockerd-rootless /usr/bin/dockerd-rootless.sh --docker-image ./image.tar
```

The fixture selects the same workload name in both daemons. It checks separate
engine IDs, data directories, Unix sockets, subordinate ranges and RootlessKit
network namespaces. The fixture adds only the two IPv6 receiver host routes in
each verified helper namespace. It checks opposite first-send decisions for TCP
and UDP on IPv4 and IPv6. Both brokers must close the cross-owner probes
without replying. An unarmed launch while the other owner is armed must fail
with a fresh missing-approval diagnostic from the expected broker and no
counter changes. Unrelated host and container traffic must stay outside the
guards. The fixture uses independently allocated slices and
removes its temporary daemons, stores, account and receiver on exit. This
procedure covers explicit first starts. The disposable Debian 13 run passed
this procedure with Docker 26.1.5. Helper replacement, reconnect and
automated lifecycle recovery remain open.
