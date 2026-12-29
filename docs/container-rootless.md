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
2. `arm <owner-uid> <full-container-id>` writes a boot-local, 120-second
   single-use permit. The wrapper consumes it before creating the OCI init.
   The verifier holds the verified parent through create and checks the
   created PID, user namespace, cgroup, network namespace, OCI bundle and
   runtime identity before issuing its start permit.
3. Start consumes the permit before it can return approval. The verifier
   checks the same immutable assignment and bundle and the current guard,
   PID, cgroup and namespace identities. A subsequent restart needs an
   explicit new arm after the previous instance has drained.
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

## Shipping Status

The standalone admission path has been exercised for one delegated owner with
Podman/pasta, Podman/slirp4netns and Docker/RootlessKit, and for two independent
Podman/pasta owners in one disposable Debian guest. Live helper replacement and
startup ordering across reboot or upgrade still need acceptance coverage before
distribution or default activation. A host supervisor must own configuration,
recovery and admission for every managed runtime.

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
for it to exit before unlinking its socket at
`/run/palladium-rootless/1000.sock` and removing its installation. Clear a
stale socket the same way before restarting the verifier. Restore the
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
Both brokers refused the other owner, and an armed owner could start even after
the other owner's same-name unarmed launch was refused. Ordinary host processes
and an unmanaged container reached every test endpoint. One repetition refused
the second owner's authorized launch during placement verification. The fixture
reports a failed trial if either authorized launch is refused.

The fixture removes its temporary user, containers, slices, brokers, guard pins
and receiver. It compares existing Podman workloads and the original owner's
Docker service state before and after the run.
