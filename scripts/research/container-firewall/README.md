# Reproduce the container egress experiment

Read [ADR 002](../../../docs/adr/002-container-enforcement.md) for the scope, packet paths and results. The traffic experiments use fixed destinations. Use separate disposable guests for Docker guard recovery and the supervised Podman start.

## Guest

Use a fresh x86-64 QEMU guest with systemd, unified cgroups, bpffs and a local administrator with passwordless sudo. Use an ordinary login with a user systemd instance, subordinate IDs and lingering enabled. Use clean local runtime contexts. Keep the guest isolated from other machines and their runtime sockets. Stage packages and the image first, then disconnect external networking. The reference guest used a private copy of Debian 13 Generic, QEMU TCG, 2 virtual CPUs, 2200 MiB memory and restricted user networking for SSH only. The test addresses belong to a second namespace inside that guest.

Install Docker Engine and its CLI, Podman with Netavark, catatonit, RootlessKit, passt, slirp4netns, uidmap, dbus-user-session, iproute2, nftables, bpftool, util-linux and Python 3. Use a kernel with cgroup BPF, network namespaces, veth pairs and nftables ingress. Build the two objects on a compatible Linux system with Clang, Linux UAPI and libbpf headers, then copy this directory and the objects into the guest.

```sh
for side in 0 1; do
    clang-19 -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
        -DPUBLIC="$side" -c egress.c -o "$side.o"
done
```

All four local image stores need the same unmodified Docker Official Image, `docker.io/library/python@sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391` (Python 3.13 Alpine, linux/amd64). The harness pins its configuration ID and specifies `--pull=never`. It runs a Python command as the workload. No helper, rule, privileged option, mount or new layer goes inside the container.

The reference run used a preloaded image archive compatible with both engines. In the example below, `image.tar` is a Docker save archive of that image. Start each daemon only in its own phase. Run the scripts from this directory. Use a fresh guest or reboot between configurations that change forwarding. Never flush a firewall to get a positive control.

## Podman phase

Start with both Docker services and their sockets inactive since boot. Run the following in the guest.

```sh
sudo podman load < image.tar
podman load < image.tar
sudo podman network create --ipv6 --subnet=172.27.0.0/24 --subnet=fdff:27::/64 pd131
./prepare.sh --disposable-guest
python3 measure.py init
python3 measure.py negative
python3 measure.py podman
python3 measure.py podman --once --network pod
python3 measure.py pasta
python3 measure.py slirp4netns
python3 interface.py podman
python3 interface.py pasta
python3 interface.py slirp4netns
```

The rootless pasta trial explicitly selects the test link `pdroute`. Repeat with `python3 measure.py pasta --network pasta` to check automatic selection. The slirp4netns trial enables IPv6. The pod case uses Podman's native infra process with separate cgroup parents.

### Rootless Podman With Precreated Namespaces

Use an offline disposable QEMU guest with no network adapter or default
route. The selected ordinary `/home` account needs a running systemd user
manager, subordinate IDs, stock Debian pasta, Podman with crun, and the
pinned image in its rootless store. The fixture creates its own isolated
receiver and test link.

Build the locked `guest` test driver and `egress.o` by following the
[shared guard instructions](../../../docs/container-guard.md#reproduce-the-isolated-test).
Copy this research directory and [container-guard.py](../../tests/container-guard.py)
into the guest, preserving their paths. From the copied repository root in
that guest, install the exact driver and guard object and run the fixture.

```sh
sudo install -D -m755 driver /usr/lib/palladium/driver
sudo install -D -m644 egress.o /usr/lib/palladium/egress.o
sudo install -d -m755 /run/pd131
sudo install -d -m700 /sys/fs/bpf/palladium
sudo python3 -B scripts/research/container-firewall/rootless-precreated.py \
  --disposable-guest --owner "$(id -un)"
```

The fixture uses a laboratory crun wrapper to observe the stopped init
during OCI create. It bypasses Palladium's production admission broker.
The stock guard driver verifies the policy and holds the empty parent
admission across create and first send. The fixture checks the supplied
namespace in the OCI spec and on the stopped init, then verifies the
effective egress program on that init's exact cgroup. It supervises pasta
separately with TCP and UDP port forwarding disabled in both directions.

The guard and isolated receiver count opposite first sends for two
same-owner siblings on IPv4 and IPv6 TCP and UDP. The denied destinations
must see zero arrivals. Each launch must leave the other sibling's counts
unchanged, and ordinary host traffic must stay outside both guards.
Separate launches passed on Debian 13 with Podman 5.4.2 and stock pasta.
The first sibling's helper now stays live while the second helper opens
its TAP. The fixture stops the first helper and requires the second sibling
to keep its routes and start successfully with its own guard and receiver
counts. Production admission for supplied namespaces requires separate
identity and lifecycle verification.

### Verify a stopped rootless Podman reservation

Use a fresh disposable Debian 13 QEMU guest with Podman 5.4.2, Python 3,
and util-linux `lsns` with the `ONS` column. Prepare two ordinary `/home`
accounts with working systemd user managers and subordinate IDs. Load the
[pinned image](#guest) into the selected owner's local Podman store first.
Start `podman.socket` in that owner's systemd user manager, then run with
all non-loopback guest links disconnected. Leave
`/etc/palladium/firewall-inventory.json` and
`/run/palladium-rootless/netns-diagnostic.json` absent. Use a different
guest if either path contains existing configuration.

From the matching source tree, build both test executables and inventory.

```sh
cargo test --locked -p palladium-rootless --no-run
cargo build --locked -p palladium-inventory
```

Copy the printed `palladium_rootless` and `netns_presenter` test
executables to the guest as `palladium-rootless-test` and
`netns-presenter-test`. Copy the matching `palladium-inventory` binary
and this research directory. As guest root, install the probe inputs.

```sh
install -d -o root -g root -m755 /etc/palladium /usr/lib/palladium \
  /run/palladium-rootless /run/palladium-rootless/netns
install -o root -g root -m700 palladium-rootless-test /usr/lib/palladium/netns-diagnostic-probe
install -o root -g root -m700 netns-presenter-test /usr/lib/palladium/netns-diagnostic-presenter
install -o root -g root -m755 palladium-inventory /usr/bin/palladium-inventory
```

From the copied research directory as guest root, supply the two prepared
account names. The driver requires the offline guest opt-in and bounds
command, readiness and verification waits.

```sh
python3 -B rootless-pause.py --disposable-offline-guest \
  --owner verifier --other-owner pd137pauseother
```

The probe presents the retained namespace through the stock Podman pause
view, even for a fresh owner invocation. It verifies the real stopped
container through inventory, rechecks the unchanged host placeholder and
checks the other owner's view and container list. It creates the workload
with `--pull=never` and checks `created` with PID zero. It never starts
the container. See the [rootless presentation probe](../../../docs/container-rootless.md#namespace-presentation-probe).

The driver removes the stopped fixture container and the two files it
created on clean exit. Podman's pause process can retain the owner-view
bind mount and its token after the fixture's keeper exits. Discard the guest
after success or failure. Keep the token and pause view out of subsequent
tests or any launch decision.

### Verify installed rootless Podman init

Use the [stopped reservation setup](#verify-a-stopped-rootless-podman-reservation)
in a fresh offline QEMU guest for each case. Keep the selected owner's
`podman.socket` and `podman.service` user units inactive throughout. Require
an absent `/run/user/<uid>/podman` directory and no broker socket, lock,
assignments or guard pins. Copy the research scripts and
[container-guard.py](../../tests/container-guard.py) preserving their paths.
Build the ordinary wrapper with `cargo build --locked -p palladium-rootless`
and the [shared egress object](../../../docs/container-guard.md#reproduce-the-isolated-test).
After installing the matching probe, presenter and inventory as above,
install the additional guest inputs as root.

```sh
install -m755 palladium-rootless /usr/lib/palladium/palladium-rootless
install -m644 egress.o /usr/lib/palladium/egress.o
install -d -m755 /run/pd131
install -d -m700 /run/palladium-rootless/assignments /sys/fs/bpf/palladium
timeout -k 10s 240s python3 -B scripts/research/container-firewall/rootless-init.py \
  --disposable-offline-guest --owner verifier --other-owner pd137pauseother --case init
```

In another fresh guest repeat with `--case foreign`. Both runs use the
installed wrapper and an ignored one-request test broker. The broker binds
the reservation to the stopped inventory target, locked assignment, direct
API peer and empty guarded slice. In the first case it verifies the stopped
init's effective egress program and parent against the pinned conmon. In
the second case the driver stops the selected listener through its pidfd
after preflight. It checks every thread is stopped before a second live
same-owner listener receives the same container ID. Both the foreign
callback and the delayed request must fail before OCI create.

For `--case transport`, use a fresh guest with stock pasta, iproute2 and
nftables. The guest driver creates the isolated `pdroute` link and supervises
a foreground pasta process with port forwarding disabled. The driver uses
the stock Debian pasta profile's supported `--netns /proc/<init>/ns/net`
operand. It pins the guarded stopped init and checks both host and keeper
views against the retained reservation before and after helper setup.
The probe pins the mapped helper and checks its executable, namespaces,
parent, driver cgroup and cgroup namespace, and TAP descriptor. The
driver repeats the stopped-init checks and verifies IPv4 and IPv6 receiver
routes in the held namespace. It reaps pasta and requires the TAP and routes
to disappear. The probe checks the original pidfd for exit and rechecks the
guarded stopped init. Guard and receiver counters must remain zero.

Use `--case transport-local` with `--native-stopped-test-sha256` to
repeat those checks inside a host-retained namespace using owner-local
stopped inventory. The `transport-local-native` variant uses the same
digest and supplies the retained path through the native create API with
the lab wrapper selected. The stopped inspect must preserve the path and
use that exact wrapper before guarded init.

The user manager owns the actual Podman scopes. Their identities corroborate
the caller under the trusted-owner model. None of these cases sends an OCI start,
publishes ordinary permits or grants the installed broker a new network
mode. Discard each guest after the trial, including on failure.

### Compare stopped rootless Podman inventory

Use the installed rootless fixture setup above for `--case inventory-native`
and `--case inventory-compat`, each in a separate fresh offline QEMU guest.
The selected owner needs a working user manager, an empty container list and
the exact pinned offline image used by the fixture. The second owner is the
unchanged inventory control.

The native arm sends the Podman 5.4.2 sync list GET with namespace and size
inspection disabled. Sync can reconcile stored state and emit an event.
The compatibility arm sends the version, list and full inspect GETs in
order. Collect `PALLADIUM_INVENTORY_SAMPLE` and
`PALLADIUM_INVENTORY_STATE` for both arms. The fixture samples the pinned
listener and reservation before and after each request. It checks the exact
stopped subject without sending init or start or creating a guard assignment.

On Debian 13 with stock Podman 5.4.2, one fresh guest per arm reported the
expected `created` state, PID zero and empty reservation at each sample.
An earlier guarded launch fixture observed the same release's compatibility
reads leave the pinned Podman leader in the reserved namespace and refused
before init. The clean compatibility sample leaves that intermittent
failure unresolved.

To also compare the exact native response with the protected stopped
binding, install the matching `palladium-inventory` **test executable** as
root at `/usr/lib/palladium/native-stopped-binding-test` with mode `0700`.
Run the native arm with `--native-stopped-test-sha256` and its SHA-256 digest.
The driver passes the response directly to that ignored test over stdin.
The test checks the fixture configuration and the original response, then
requires a refusal after changing the container ID in a copy of the row.

To exercise the status-only diagnostic, install the matching ordinary
`palladium-inventory` executable and run `--case inventory-diagnostic` in a
fresh guest with the same empty-owner setup. The fixture checks the stopped
binding and requires silent refusal for a different listener PID, GID,
opaque target or full container ID. Both reservation samples must be empty.

To observe the ordinary watcher, use `--case inventory-watch` in a fresh
guest with the same held namespace, direct listener and stopped workload.
The driver starts the installed `palladium-inventory --watch` and terminates
it on the first report from its initial authoritative refresh. It records
the endpoint outcome and samples the pinned listener and reservation before
the refresh and after that report. The initial result describes a cold
watcher cycle. An unchanged later revision does not produce a watch report.

### Interpret Stopped Rootless Podman Profiles

On Debian 13 with stock Podman 5.4.2, separate offline guests used
`podman create` with the pinned image and a managed wrapper. Two native
inspections per guest matched the full ID, image, parent and wrapper path
in `OCIRuntime`. The listener saw the same wrapper inode as the host.
Compatibility inspect omitted `OCIRuntime`. The subjects remained in
`created` state with PID zero and a zero start time. No guest issued an
OCI create or start.

Both `--cgroups=no-conmon` and the `--cgroups=enabled` control returned
`HostConfig.Cgroups` set to `default`. [Native inspect](https://github.com/containers/podman/blob/v5.4.2/libpod/container_inspect.go#L525-L529)
reports only the legacy `NoCgroups` flag. The arguments in
`Config.CreateCommand` differed, but that field comes from
[optional request metadata](https://github.com/containers/podman/blob/v5.4.2/pkg/specgen/specgen.go#L168-L174).
Neither field proves `no-conmon`.

With `--cap-drop=ALL`, native `HostConfig.CapDrop` listed all 11 defaults
from this guest's `host.security.capabilities`. `EffectiveCaps` and
`BoundingCaps` were null. With default capabilities, the drop list was
empty and each array had 11 entries. Podman [compares the configured
defaults with the OCI bounding set](https://github.com/containers/podman/blob/v5.4.2/libpod/container_inspect_linux.go#L139-L176).
This comparison cannot establish a live process's capability sets.

A separate offline test sent one native create request with
[`cgroups_mode` set to `no-conmon`](https://github.com/containers/podman/blob/v5.4.2/pkg/specgen/generate/namespaces.go#L290-L296)
to a trusted, pinned listener. The `201` receipt returned a full ID and no
warnings. Two rounds of native list and inspect matched the ID, image and
fixture label. Both inspections matched the parent and managed wrapper.
The parent remained empty.
The test issued no OCI create or start and installed no guard or broker.
The request records what the host asked Podman to create. Enrollment still
needs durable inhibition, a protected inventory binding and guard checks.

### Check the Stopped Podman Research Build

The ordinary inventory build rejects `--verify-rootless-podman-profile`.
Only a debug build with the research feature can select this status check.
It compares the protected binding and pinned listener with the measured
Linux amd64 fixture, including its label and `/bin/true` command.
A match grants no permission to start a workload.

The same debug feature adds a private, root-only
`--preflight-rootless-podman-profile` check before a container ID exists.
It requires one conventional Podman instance for the owner with no bindings,
an empty parent, two empty native lists and one approved local image.
The disposable Podman 5.4.2 fixture returned matching image data twice.
The check uses only GET requests. Podman's sync list can reconcile state
and emit an event. Success describes those observations only. It creates
no binding, enrollment record, guard or permission to launch.

The root harness supplies a single-link `root:root` file with mode `0600`
on read-only standard input, limited to 4096 bytes. Its JSON holds
`version` 1, `setup`, `image_digest` and `image_config_digest`.
The setup object contains `uid`, `gid`, listener `pid`, `socket` (device,
inode and ctime in seconds and nanoseconds), `parent` (device and inode),
`instance`, `image_id`, `home` and `slice`. The image ID is lowercase hex.
The manifest digest includes its `sha256:` prefix. The image config digest
is lowercase SHA-256 hex over compact UTF-8 JSON with keys `Cmd`, `Env`
and `WorkingDir` in that order. The harness must retain the original
listener, socket and parent through the check.

```sh
cargo test --locked --offline -p palladium-inventory stopped_profile_mode
cargo test --locked --offline -p palladium-inventory --features research-podman-stopped-profile podman_stopped
cargo test --locked --offline -p palladium-firewall-inventory --features research-podman-stopped-profile podman::profile
```

### Test the inhibited Podman metadata controller

Only a Linux debug build of `palladium-rootless` with the explicit
`research-podman-create` feature recognizes
`research-create-inhibited-podman UID INSTANCE`. The operator must trust
the delegated owner and keep all other clients quiescent. Use a disposable
offline guest and a fresh owner. The controller starts no service, launches
no workload and grants no admission.

A root supervisor starts the direct Podman 5.4.2 service from a clean
environment and retains its pidfd, endpoint, empty parent and runtime
configuration descriptors. It must remain the controller's parent.
The service has no PAM session or delegation. Its arguments select
`--runtime=/usr/lib/palladium/palladium-rootless-managed`, `system service`,
`--time=0` and the owner's conventional Unix socket. Pass no module or
override. Set `CONTAINERS_CONF` to
`/run/palladium-rootless/UID.podman.conf`. The root-owned file has mode
`0644` and these exact bytes with a final newline.

```toml
[engine]
runtime = "/usr/lib/palladium/palladium-rootless-managed"
[engine.platform_to_oci_runtime]
"linux/amd64" = "/usr/lib/palladium/palladium-rootless-managed"
```

[Podman selects a runtime by image platform](https://github.com/containers/podman/blob/v5.4.2/pkg/specgen/generate/container_create.go#L167-L174).
The standalone launch-profile probe verified both settings, matching
configuration and wrapper inodes in the listener mount view, and the
managed runtime in two stopped inspections. The probe used a private
socket under `/run/pd131`. This was a fixture test of the configuration.

The supervisor supplies the preflight file above on standard input and
a single-link `root:root` plan with mode `0600` at
`/etc/palladium/rootless-managed/UID.json`. Its version is 1 and the
operation is `trusted-system-podman-create-only`. Include `owner_uid`,
`instance`, `deployment`, a positive `generation`, current `boot_id`,
and `issued_uptime` and `expires_uptime` in whole seconds at most 120
seconds apart. Use 32-byte JSON arrays for `approval_sha256`,
`inventory_sha256` and `managed_sha256` over the exact preflight file,
protected inventory and managed executable. The `launcher` object records
the transient `unit` (`pd137api`, 16 lowercase hex digits, `.service`),
its 32-digit lowercase hex `invocation` ID, `parent_pid`, `listener_pidfd`,
`socket_fd`, `group_fd` and `config_fd`. All descriptor numbers refer
to the supervising process.

The controller reserves the owner and locks the plan and inventory.
It checks the protected unbound inventory and empty native store, then
syncs `/var/lib/palladium/rootless/UID.inhibited` before the single
metadata request. The controller checks both the plan expiry and the
75-second local deadline at dispatch to the HTTP client. Podman may
finish processing after that window closes. The controller checks the
same limits again after syncing the pending receipt, immediately before
publishing it. The request names the local image and the fixture
command `/bin/true`. Only an exact 201 with a full ID and empty warnings
followed by two consistent never-started observations can produce
`UID.inhibited.podman-created` in that directory. The receipt binds the
intent digest, observed ID and time, and expected inventory target.
It authorizes no action. The controller never writes inventory. A separate
administrator must provision the exact protected binding before using the
stopped verifier. Preserve interrupted files and the intent on any failure.
Do not retry or infer successful creation from an intent alone.

For an opt-in empty guard attachment, use plan version 2 with the
operation `trusted-system-podman-create-and-guard` and an explicit
`guard_rule` object. The rule supports the guard's IPv4 and IPv6 address
and CIDR modes. The controller validates it before persisting intent,
then installs the guard only after verifying the stopped container. It
checks the original parent and stopped identity again before publishing
a version 2 receipt with `guard_installed: true`. Starts stay inhibited.
If the attachment or readback fails, retain the intent and any pins for
manual reconciliation.

On `9f6f368`, an offline Debian 13 guest with Podman 5.4.2 verified one
version 2 guarded receipt. It refused a wrong approval hash and descriptor
before recording intent. The accepted attempt left one stopped workload. The
empty parent had the expected direct and effective guard, with zero traffic
counters.
A duplicate create left the intent, checkpoint, receipt and guard unchanged.
The fixture issued no workload start.

The version 2 controller records `UID.inhibited.podman-stopped` before
attempting guard attachment. With the same live supervisor and unexpired
plan, `research-recover-inhibited-podman UID INSTANCE` can finish the
guard step from that checkpoint. It checks the exact intent, stopped
container, runtime defaults and pinned parent through read-only requests.
It accepts a guard only if it can verify the original attachment, or
installs one on the original unclaimed empty parent. It sends no create
or start request. An absent checkpoint, partial unverifiable guard or
pending final receipt requires manual reconciliation. Recovery leaves
the original intent and checkpoint in place.

In a separate same-boot trial, installation stopped at the checkpoint
because the egress object had yet to be provisioned. After provisioning
the checked object, recovery used the original live approval, preserved
the intent and checkpoint, and published a guarded receipt. It refused
repeat recovery while the approval was still current. The fixture
requested neither a second create nor a workload start.

To restore an empty guard after reboot, keep the original version 2 plan,
intent, checkpoint and completed guard receipt. Provision the new boot's
trusted service and empty parent as above. Supply a fresh preflight and
root-only plan at `/etc/palladium/rootless-managed/UID.podman-restore.json`
with version 3, operation `trusted-system-podman-restore-guard` and
`prior_intent_sha256` over the original intent. Keep the generation,
deployment and address rule from the original plan.

Use `research-restore-inhibited-podman UID INSTANCE` on the new boot. The
controller checks the original receipt and the same stopped workload
before attaching the guard to the newly pinned empty parent. A durable
attempt permits one restore per boot. Preserve it and any pins on
failure. The original records and start barrier stay in place.

The `9f6f368` two-boot trial restored the guard on the exact stopped
Podman workload with fresh preflight approval and a version 3 restore plan.
The boot ID changed, the original records stayed byte-identical, and the new
receipt matched the boot-specific attempt. A second restore request was refused. The
workload stayed stopped, with zero traffic counters.

#### Check a proposed binding for a stopped workload

While the original version 2 plan and original supervisor are still live,
a host administrator can check a proposed configuration without installing it.
Make a root-owned, mode-0600 copy of the complete inventory at
`/etc/palladium/rootless-managed/<uid>.podman-binding.json`. Add only the
non-Compose binding for the recorded deployment and full container ID.

Feed the original preflight approval to
`palladium-rootless research-check-stopped-podman-binding <uid> <instance>`.
This debug-only command verifies the exact intent, checkpoint, guarded receipt,
stopped workload and current attachment before returning success. It acquires
the existing owner lock and keeps the installed inventory unbound. It publishes
no binding, starts no workload and grants no later launch authority. A missing
or changed file, expired plan, lost supervisor or changed guard requires a new
operator decision. The version 2 check is scoped to the original boot.

With a version 2 plan bound to a protected acquisition receipt, use
`palladium-rootless research-check-podman-first-start <uid> <instance>` with the
same original approval and binding proposal. This check also requires the
confirmed repository rule to match the installed guard and the stopped
container to report the approved manifest in both inspections. The result
is an observation. The workload stays stopped and the original start barrier
and records stay in place.

To observe the live OCI peer in the disposable guest, run
`palladium-rootless research-probe-podman-callback <uid> <instance>` with the
same approval. The debug-only probe records one request, checks the managed
wrapper and its conmon parent against the pinned listener's cgroup, and closes
the callback channel without a permit. The request record makes the probe
terminal for that enrollment, even if Podman returns an ambiguous result.

#### Try one guarded start in a disposable guest

Use a fresh version 2 guarded enrollment on the same boot, with the
repository acquisition receipt and the proposed binding staged. Keep the
original approval current. The guest must have a dedicated, quiescent
Podman listener in the root-only API directory. The listener's lineage
does not distinguish concurrent requests admitted through it, so the host
controller must be its sole client for the trial.

Stage a root-owned, mode-0600
`/etc/palladium/rootless-managed/<uid>.podman-start.json` with `version: 1`,
`operation: "podman-guarded-start-once"` and `evidence_sha256` as 32 byte
values. Calculate the digest by hashing the ASCII domain
`palladium.podman.guarded-start.v1` followed by the raw SHA-256 digests of
the plan, intent, checkpoint, guarded receipt and proposed binding files in
that order. Hash the exact file bytes.

Feed the original preflight approval to
`palladium-rootless research-start-podman-once <uid> <instance>`. The
controller records the single request before dispatch. It checks the
`/bin/true` OCI fixture, verifies that each wrapper and parent share the
pinned listener's user and mount namespaces, and verifies the original
guard on the prepared child cgroup before issuing the one-use permit. Success also requires
the pinned API to report a clean exit of the original container and the
parent to be empty again. The request and permit records stay in place
for reconciliation after a refusal, interruption or ambiguous reply.
Use a fresh enrollment for another trial. A callback probe and a guarded
start cannot reuse the same enrollment.

#### Create a stopped managed Podman workload in a retained namespace

The debug egress controller also accepts the version 2 operation
`trusted-system-podman-create-and-guard-retained-egress`. The original root
supervisor holds a descriptor opened through a network namespace link.
The plan's `reservation` supplies its `fd`, kernel `identity` as
`[device, inode]`, and the host `placeholder` identity in the same format.
The controller derives the path from the workload owner and guard slice.
The supervisor must keep the descriptor live and the host placeholder
and listener-visible mount intact through the guarded receipt.

Run creation and same-boot stopped recovery with the original supervisor.
The native inspect must report the exact reserved path and a stopped
workload before the receipt is published. The retained operation stays
inhibited until the separate `podman-guarded-retained-egress-once` approval
binds the supervised foreground pasta process, its original supervisor-held
pidfd and the live TAP descriptor. Use the digest domain
`palladium.podman.guarded-retained-egress.v1` with the same five input files.
The supervisor prepares the derived `/run/user/<uid>/palladium-<nonce>/net`
alias in the helper's mount view for stock AppArmor. The OCI configuration
uses the protected reservation. The controller verifies the alias and uses
the kernel TAP namespace query to confirm the live transport before launch.
A retained launch requires an empty namespace before create and the sole
guarded init at start. The
same-boot status and pending-only abort use the original records through
local inspection even if the helper has exited.

#### Check the managed Podman traffic fixture

Build the debug controller with `--features research-podman-egress` and use
a fresh offline guest. Install the same debug binary as both the controller
and the managed OCI wrapper. Prepare the isolated receivers used by
`rootless-owners.py` and confirm reachability with ordinary rootless pasta
before taking the receiver counter baseline.

Use a fresh version 2 plan with operation
`trusted-system-podman-create-and-guard-egress`. Verify the image acquisition
and bind its receipt before creation. Confirm the Limit rule for
`10.211.0.2` and `fdab::2`. Use start operation
`podman-guarded-egress-once` and digest domain
`palladium.podman.guarded-egress.v1` with the same five input files as the
ordinary guarded start.

The fixed command tries both denied destinations before the allowed pair.
Require a clean exit, positive BPF drop and pass counters for TCP and UDP in
both families, zero denied arrivals and positive allowed arrivals at the
receiver. The original guard and approvals must survive, and replay must
leave the recorded launch and receiver counts unchanged.
If the launch readback times out after publishing the permit, use the
status command below with the original approval while it is current.
Require its verified clean-exit result before counting the trial as a
success. Keep the original one-use record and use a fresh guest for any
further launch.

While the original approval and supervisor are still live on the same boot,
feed the approval to `palladium-rootless research-check-podman-start-status
<uid> <instance>`. The diagnostic keeps the recorded attempt inhibited.
An unpublished permit can identify a guarded init waiting for Start when
the exact task and cgroup are still observable. A published permit can
establish a clean exit only with matching native readback and an empty
parent. Permit publication alone leaves the outcome unresolved. The
diagnostic sends read-only API requests and leaves the guard and records
in place for the operator.

Append `--transport` to check the original supervised helper and its TAP
alongside the recorded start outcome. The check uses the exact approved
process and retained namespace. If custody cannot be verified, keep starts
inhibited and preserve the existing guard and attempt records.

The separate debug command
`palladium-rootless research-abort-pending-podman-start <uid> <instance>`
uses the same live, same-boot approval to end the exact verified init
while its start permit is still pending. It records one abort attempt
before signaling the pinned task. It reports task exit and whether the
guarded parent is empty. A published permit, an unverified init or a
previous abort attempt refuses the operation. The command preserves the
guard and all evidence. Podman may still show its earlier state or PID
after the kernel confirms exit.

In a disposable Debian 13 guest with Podman 5.4.2, the original container
still read back as `initialized` with its old PID after a successful abort.
The owning user ran an ordinary `podman stop --time 1 <full-id>` against the
same rootless store. Two subsequent reads agreed on `exited`, PID zero, and
the original never-started timestamp. The guard and abort record remained
intact, the sibling process stayed alive, and a repeated launch was refused.

For this observation, require a successful guarded abort, confirm that the
original PID has exited and the guarded parent is empty, then use the exact
container ID and owner from the recorded attempt. Verify the result through
the pinned Podman endpoint. Treat a command's success and a confirmed
stopped observation as separate checks before any new approval.

After the version 3 restore has completed in the new boot, the same proposal
file can be checked with
`palladium-rootless research-check-restored-podman-binding <uid> <instance>`.
Supply the still-current preflight approval used for the restore while its
supervisor is live. This checks both the original records and the exact
boot-specific restore attempt and receipt before inspecting the stopped
workload and the restored attachment. It cannot publish new records or bind
the proposed row.

Before publishing either guarded receipt, the controller rechecks the
same attached program and verifies the parent is still empty. A changed
or unverifiable guard, occupied parent or expired approval leaves the
pending record in place for manual reconciliation. The receipt records
the attachment check made just before publication.

Run these tests without an engine or a VM.

```sh
cargo test --locked --offline -p palladium-rootless --features research-podman-create --bin palladium-rootless managed::
cargo test --locked --offline -p palladium-firewall-inventory --features research-podman-create podman::profile
```

### Test watcher reads during a fixture pause

On Linux with local Unix socket support, run this test from the repository root.
It uses only a temporary directory, fake Podman listeners and fixture locks.

```sh
cargo test --locked --offline -p palladium-inventory -- inventory::tests::quiesce
```

The test wraps the watcher's actual source refresh with a shared file lock.
Before replying to each version, list, inspect and events request, the fake
server checks that another reader can enter and an exclusive writer cannot.
A poll during an exclusive pause must report the selected source offline and
discard its cached rows. A separate slot must still refresh. After release,
the selected slot must request a full snapshot and issue a new incarnation.

Both slots use the test user's UID. The installed watcher takes no such lock.
The test requires a poll during the pause. It does not cover pauses missed
between polls, delivery of the offline report to a consumer, or independent
Podman clients. It grants no launch authority.

### Exercise the installed inventory reader during a fixture pause

Use a fresh disposable QEMU guest with `-accel tcg -nic none`, an installed helper
package, and stock Podman 5.4.2. The ordinary `verifier` account must already
have the pinned offline image from the fixture setup above. Leave the firewall
daemon and inventory socket inactive and start with no inventory config or
inventory worker override. Build the optional debug inventory binary and run
its fixture tests as an unprivileged user with local Unix socket support.

```sh
cargo build --locked --offline -p palladium-inventory --features fixture-watcher-pause
cargo test --locked --offline -p palladium-inventory --features fixture-watcher-pause \
  inventory::tests::quiesce::installed -- --include-ignored
```

In the guest, stage that binary at `/usr/lib/palladium/palladium-inventory-pause-fixture`
as root, mode `0755`. From a root shell in the copied fixture directory, run:

```sh
python3 -B installed-watcher-two-owners.py --disposable-guest
```

The controller creates a fresh `pd137-pause-a` account, copies the pinned
image, and starts one ordinary network-disabled sleeping container per owner
before configuring the inventory bindings. It provisions the stable `0600`
lock and generation file under root-owned `0700` `/run/palladium-watch-pause`
and replaces only `ExecStart` in a volatile inventory worker drop-in. The
worker uses the packaged sandbox and produces the ordinary v1 feed.

The controller acquires the exclusive lock first, waits for the selected
workload to appear offline, then lets the Podman service idle independently
with its activation socket still open. Allow at least 15 seconds for the
idle and watcher transitions. While the lock is held, the other owner's
rename must reach the installed view with the same live binding, and the
selected service must remain inactive. The controller advances the generation
atomically and checks the stable lock inode. An independent read then
activates the selected service while its watcher row remains offline. Release
must restore the original target with a fresh incarnation. The unit test
separately changes the marker entirely between polls and requires full
refreshes of both selected aliases.

This opt-in covers the installed stream reader's cache, hint reads and full
snapshot requests for the selected UID. The one-shot inventory commands,
stopped-binding verifiers, supervised broker and independent Podman clients
use their existing paths. A private lock held by the lab is evidence of
reader suppression, with no v1 acknowledgment or launch authority. Require
both `PASS` lines and discard the guest afterward.

### Test the private pause producer framing

The producer-side prototype runs in tests with bounded in-memory I/O, the
real inventory refresh and a real fixture flock. Use the same optional
debug feature as the installed reader test.

```sh
cargo test --locked --offline -p palladium-inventory --features fixture-watcher-pause \
  inventory::fixture_exchange
```

One connection sends a private `ready` message containing a full v1 snapshot
at sequence 1. After the baseline flush, it reads one newline-terminated
challenge of at most 64 KiB. The challenge must match the boot, connection,
selected nonzero UID, every configured Podman source and its explicit bound
targets, exact directory, lock and generation evidence, and the flushed
sequence. Its nonce must be nonzero. One matching challenge produces an
`evidence` envelope with that echo and a full v1 snapshot at sequence 2, even
when the report revision matches the baseline. The response line is bounded
by the normal frame limit. The controller supplies a fresh nonce for each
connection, and a second challenge gets no reply in this model.

The caller retains the exclusive descriptor throughout. The producer
distinguishes genuine flock contention from invalid evidence and checks both
the contention and the exact offline shape around each refresh. The mock
supplies boot and connection identities and a fixed configuration. The
installed worker fixture below checks the peer, uses kernel-sourced
identities, bounds the exchange and rechecks its configuration. A controller
still needs to retain and independently verify the exclusive descriptor
through the consumer check.

### Test when the consumer could acknowledge a pause

Run the consumer tests without a watcher, engine or socket.

```sh
cargo test --locked --offline -p palladium-firewalld -- inventory::tests::pause
```

One test decodes the producer's shared wire fixture, whose host device and
inode identifiers are normalized. It matches an independent test challenge
against the evidence and installs the inner frame through `Stream::ingest`.
The consumer takes the State lock before the Inventory lock, releases the
Inventory lock for expiry, and checks that the installed view is still
current and fresh. A stale or replaced baseline, a mismatched echo or an
unrelated pending trial prevents an acknowledgment result. Ordinary v1
decoding rejects the private envelopes.

The separate rollback test models a trusted producer in memory. It pairs a
private request with a forced full v1 snapshot on the same connection. The
request names a boot, owner UID, nonce, two Podman sources with one target
each, and the last sequence the producer had already sent. This includes
buffered frames.

The daemon's stream must install the next snapshot with both sources offline
and no selected incarnation. The test runs pending change expiration with a
mock enforcer and checks the installed view again before returning the
request and sequence. A failed rollback blocks acknowledgment. A binding
for another owner stays current. Any remaining policy trial, including one
for another owner, also blocks acknowledgment. A heartbeat, a buffered offline
snapshot, a reconnect and a replay all fail the check.

The producer metadata is an assumption. V1 carries no pause request or
acknowledgment. The tests do not authenticate a controller, coordinate
the installed watcher with the daemon or authorize a start.

### Exercise the private transport on a connected socket pair

The transport test holds an exclusive fixture lock while it reads the
producer's private frames and sends the reverse challenge through the same
credential-checked Unix socket. Both directions share one absolute deadline,
including data already buffered before expiry. The tests cover a wrong peer,
a busy lock, malformed or truncated framing, and a peer that stops reading or
writing. Dropping the transport releases its lock.

```sh
cargo test --locked --offline -p palladium-firewalld -- \
  inventory::tests::pause::wire::transport --include-ignored
```

This test uses an explicit expected PID and UID for its socket pair. The
installed fixture still needs root-only peer selection, protected lock and
generation binding, and a controller that retains the checked connection
through the State gate. Socket activation can report the listening socket's
credentials to the connector, so a peer PID alone does not identify the
accepted inventory worker.

### Observe listener and worker credentials on the installed socket

Use a freshly booted disposable Debian QEMU guest with `-nic none`, the
matching helper package. Leave the firewall daemon and inventory socket
inactive. Build the ignored inventory test binary with:

```sh
cargo test --locked --offline -p palladium-inventory --no-run
```

Copy that test executable into the guest as
`/usr/local/libexec/palladium-inventory-peer-tests`. From a root shell, stage
an empty inventory and private opt-in before starting the packaged socket.

```sh
set -eu
test "$(id -u)" -eq 0
test "$(systemd-detect-virt --vm)" = qemu
test "$(ls -A /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test "$(systemctl show -p ActiveState --value palladium-firewalld.service)" = inactive
test "$(systemctl show -p ActiveState --value palladium-inventory.socket)" = inactive
test ! -e /run/palladium-inventory-peer-fixture
test ! -L /run/palladium-inventory-peer-fixture

inventory=/etc/palladium/firewall-inventory.json
test ! -L "$inventory"
if test -e "$inventory"; then
  test -f "$inventory"
  test "$(stat -c '%u:%h' "$inventory")" = 0:1
  saved=$(mktemp -d /root/palladium-peer-probe.XXXXXXXX)
  mv -- "$inventory" "$saved/firewall-inventory.json"
fi
(umask 077; set -C; printf '%s\n' '{"version":1,"instances":[]}' > "$inventory")
(umask 077; set -C; printf 'probe\n' > /run/palladium-inventory-peer-fixture)
systemctl start palladium-inventory.socket
/usr/local/libexec/palladium-inventory-peer-tests \
  inventory::tests::installed_peer --include-ignored --nocapture
```

The probe enables `SO_PASSCRED` before connecting and reads kernel
`SCM_CREDENTIALS` alongside the ordinary v1 frame. It expects PID 1 as the
root listener peer and a distinct root frame sender matching the installed
unit's `MainPID` and executable. The worker's stdin and stdout must share the
accepted socket. Reconnect uses the same listener only after the first worker
exits, and requires a new worker and accepted endpoint. This observes sender
provenance in the disposable setup, without changing the stock unit or
exercising a challenge or State gate. Discard the guest after the trial.

### Exercise the authenticated worker exchange in a disposable guest

Build the separate debug worker with the explicit exchange feature.

```sh
cargo build --locked --offline -p palladium-inventory --features fixture-watcher-exchange
```

Use a fresh Debian QEMU guest with `-nic none`, the packaged inventory socket
and an inactive firewall daemon. Stage the debug worker as root, mode `0755`,
at `/usr/lib/palladium/palladium-inventory-pause-exchange`. Provision the
private watcher pause directory, lock and generation as above, and add a
root-owned, single-link `0600` file named `exchange` containing `probe` and a
newline. Configure a protected v1 inventory containing only explicitly bound
Podman sources for one nonzero UID. The socket paths can be absent for this
framing trial. The controller must retain the exclusive FD for the exact
preprovisioned lock from before connect through the last response.

Add `/run/systemd/system/palladium-inventory@.service.d/pause-exchange.conf`
with this override, replacing `UID` with the selected numeric UID. Reload
systemd and start only `palladium-inventory.socket`.

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/palladium/palladium-inventory-pause-exchange --stream-pause-exchange-fixture UID
```

From a root shell in the copied fixture directory, run the tracked controller
with the same selected UID. This example uses UID 1201.

```sh
python3 -B private-installed-exchange.py --disposable-guest --owner-uid 1201
```

The worker checks that stdin and stdout share the accepted socket, pins the
root connector credentials and enables `SO_PASSCRED` before emitting `ready`.
Every chunk of the reverse challenge must carry those same credentials. The
controller checks PID 1 as the listener peer, then matches the root frame
sender to the accepted unit's `MainPID`, staged executable and shared worker
stdin/stdout inode. It sends the challenge with a fresh nonce, the worker
token from the checked `ready`, and the independently
verified boot, configured target set and lease evidence. The lease includes
device/inode pairs for the directory, lock and generation marker, and the
marker's numeric generation. The controller compares the evidence against
that exact request.

One 30-second deadline covers the worker exchange. The worker rechecks the
protected inventory in source order, including literal socket spelling, and
rechecks the lease evidence around each refresh. Kernel
lock contention establishes that the inode is locked. The trusted controller
establishes continuity by keeping its exclusive descriptor open. The worker
serves one exchange on that connection, with a fresh token after reconnect.
Require a matching reply, rejection of the old challenge on reconnect, and
another matching reply on a third worker. The controller checks that the
lock, generation, boot, configuration and listener remain the same through
all three exchanges.
The fixture produces private evidence only and does not install a daemon view
or run the State gate. Discard the guest afterward.

### Keep a fixture worker alive for a final verifier check

Append `--hold-for-verifier` to the private worker's `ExecStart` command in a
separate disposable trial. After flushing the same evidence, the worker keeps
the checked connection and its pinned lease files until the connector closes,
sends the exact line `done\n`, or reaches the original 30-second deadline.
Nonempty terminal bytes must come from the original authenticated peer. The
terminal line ends the exchange and produces no reply. The ordinary one-shot
controller above still uses the original worker mode.

The State-side prerequisite runs against `State<E>` in the daemon tests,
with the fixture kernel enforcer and shared wire sample. It accepts only a
fresh State with no inventory view or pending change. It installs the two
offline snapshots, runs expiry with the Inventory lock released, and calls
the final verifier outside State. It checks the same view under one deadline
and clears only its own temporary view when it can reacquire the locks. A
failed verifier, view replacement, expired budget or contended State stops
the check.

```sh
cargo test --locked --offline -p palladium-firewalld -- inventory::tests::pause::wire::offline
```

### Check an already-offline view in the installed daemon

Use the held-worker override in a new no-NIC Debian QEMU guest and an unused
installed firewall State. Prepare one nonzero UID, one explicitly bound
Podman source and the literal socket `/run/user/UID/lab-podman.sock`, with
no listening runtime. Use a single root `0600` inventory config without
Compose metadata. In `/run/palladium-watch-pause`, add a separate root-owned,
single-link `0600` file `state` containing `probe` and a newline. Keep the
stable lock unheld for the daemon fixture to acquire. Stage the daemon test
binary at `/usr/local/libexec/palladium-firewalld-pause-state-tests` as root,
mode `0755`, after building it with:

```sh
cargo test --locked --offline -p palladium-firewalld --no-run
```

Use this exact volatile override at
`/run/systemd/system/palladium-firewalld.service.d/pause-state-fixture.conf`.
It changes startup and exit handling while retaining the installed sandbox.

```ini
[Service]
Type=exec
Restart=no
RuntimeMaxSec=30s
TimeoutStopSec=1s
ExecStart=
ExecStart=/usr/local/libexec/palladium-firewalld-pause-state-tests api::inventory::installed_pause::installed_offline_pause_state --exact --ignored --nocapture
```

Reload systemd and start `palladium-firewalld.service`. The ignored test
checks the exact service and disposable guest before invoking the real daemon
startup. The fixture takes the exclusive lock, opens the real nftables State
and runs one private exchange before opening the public listener or spawning
the ordinary watcher. It checks per-chunk worker credentials, its pidfd,
installed template, executable and accepted socket, and the literal config,
independent target and lease. The final verifier runs outside State before
the exact current-view check. The fixture closes the socket before releasing
its lock. Require the test's `PASS` and exit status 0. Discard the guest.

This trial starts with an offline target and no pending change. It covers
the installed State gate for that case. Live-to-offline invalidation and
rollback remain separate tests.

### Test the live-to-offline lease handoff

Run the staged handoff tests with the private fixture feature.

```sh
cargo test --locked --offline -p palladium-inventory --features fixture-watcher-exchange \
  inventory::fixture_exchange::tests
```

The model holds a real outer shared flock while checking a live fixture
report. Each selected target must be online with unsupported coverage and a
non-null incarnation. A private `release` frame must match the boot, watcher,
owner, source and target set, sequence 1, exact lease evidence and a nonzero
nonce. It consumes the shared phase. After release the worker remains parked,
without a runtime read, until the ordinary challenge matches the same scope
and uses a different nonzero nonce. The parked phase requires actual exclusive
contention on the pinned inode. Literal config and the generation tuple must
remain unchanged under the same deadline. The tests use a synthetic live
report and the real offline inventory refresh.

### Exercise the live-to-offline worker in a disposable guest

Use the authenticated exchange build in a fresh Debian QEMU guest with
`-nic none` and its installed inventory socket initially inactive. Copy this
research directory into the guest and stage the worker as root at
`/usr/lib/palladium/palladium-inventory-pause-exchange` with mode `0755`, as in
the already-offline trial. Use a seed with stock Podman 5.4.2, the `verifier`
user's pinned offline image and no existing inventory configuration or lab
override. Keep the installed firewall daemon inactive.

Run the following preparation once from the copied research directory as
root. The existing watcher setup creates a fresh `pd137-pause-a` owner and
loads the pinned image without network access. `subject` starts one ordinary
stock container with `--network=none` and `--pull=never` before verification.

```sh
python3 -B - <<'PY'
import importlib
import json
import os
from pathlib import Path

trial = importlib.import_module("private-installed-live-exchange")
wire, fixture, owners = trial.wire, trial.watcher, trial.owners
trial.require_guest()
drop_in = Path(wire.DROP_IN)
wire.need(not any(os.path.lexists(path) for path in (
    wire.CONFIG, wire.DOMAIN, wire.SOCKET, drop_in.parent,
    Path("/etc/systemd/system") / drop_in.parent.name,
)), "Use a fresh guest without inventory configuration, overrides or sockets")
os.umask(0o077)
owner, _ = fixture.accounts()
container = fixture.subject(owner)
uid = owner.pw_uid
wire.CONFIG.parent.mkdir(exist_ok=True)
fixture.private_file(wire.CONFIG, json.dumps({"version": 1, "instances": [{
    "id": "live", "runtime": "podman", "owner_uid": uid,
    "socket": str(owners.runtime_socket(owner)),
    "bindings": [{"deployment": "live", "container_id": container}],
}]}).encode())
wire.DOMAIN.mkdir(mode=0o700)
fixture.private_file(wire.DOMAIN / f"{uid}.lock", b"")
fixture.private_file(wire.DOMAIN / f"{uid}.generation", b"1\n")
fixture.private_file(trial.MARKER, b"probe\n")
drop_in.parent.mkdir(mode=0o700)
fixture.private_file(drop_in, (f"[Service]\nExecStart=\nExecStart={wire.WORKER} "
                              f"--stream-pause-live-exchange-fixture {uid}\n").encode())
owners.run("systemctl", "daemon-reload")
owners.run("systemctl", "start", "palladium-inventory.socket")
print(f"python3 -B private-installed-live-exchange.py --disposable-guest --owner-uid {uid} --container-id {container}")
PY
```

Run the printed command using that independently recorded full ID. Keep the
workload and configuration fixed and leave the lock unheld until the
controller takes it. The controller checks the stock client and server
versions, rootless owner socket, exact protected configuration and sole
running fixture subject before connecting. It issues no Podman commands
during the exchange.

The controller requires a credential-verified live snapshot at sequence 1
and confirms the shared lock blocks an exclusive attempt. It authenticates
the exact release echo, acquires and retains the exclusive lock, and checks
the distinct challenge gets a fresh offline snapshot at sequence 2 from the
same worker. It verifies the same target with null incarnation and rechecks
the scope, pidfd and accepted endpoint before `done`. Require both `PASS`
lines and exit 0. The worker must close without further evidence before the
controller drops the lock.

After release, the cooperating worker's blocked refresh never contacts
Podman. This controller gives no launch or policy authority. Discard the
guest after the trial.

### Check live binding invalidation in the installed daemon

Prepare the same stock live owner, exact container and inventory worker as
above in a new disposable no-NIC guest with unused installed firewall State.
Leave the workload running. The daemon test uses the inventory socket
itself, so omit the Python controller's `main` exchange. Before startup, use
its `check_subject` helper to verify stock Podman and record the full ID from
fixture preparation. Create `/run/palladium-watch-pause/state-live` as a
root-owned, single-link `0600` file containing that independently recorded
full ID and a newline. Leave the stable lease unheld and keep the generation
fixed through the trial.

Stage the daemon test binary as in the already-offline trial, at
`/usr/local/libexec/palladium-firewalld-pause-state-tests`. Set the only
daemon override at
`/run/systemd/system/palladium-firewalld.service.d/pause-live-state-fixture.conf`.

```ini
[Service]
Type=exec
Restart=no
RuntimeMaxSec=30s
TimeoutStopSec=1s
ExecStart=
ExecStart=/usr/local/libexec/palladium-firewalld-pause-state-tests api::inventory::installed_pause::installed_live_pause_state --exact --ignored --nocapture
```

Reload systemd and start `palladium-firewalld.service`. Require the `PASS`
line, service success and exit, and absence of the public firewall socket.
The ignored test opens the real nftables State under the installed sandbox
before spawning the ordinary watcher. It verifies the configured target's
live binding is current in sequence 1 while the authenticated worker holds
the shared lease. It takes the exclusive lease after the matching release,
installs the fresh offline sequence 2 on the same Stream, and checks that
the old binding is invalid and that offline rebinding is refused. It runs
normal State expiry, checks the same installed view with no pending or
recovering change, rechecks the worker and held lease, and closes the socket
under that lease. Discard the guest after the trial. This trial starts no
workload and neither stages a policy change nor exercises rollback.

### Check Rollback Before the Trial Deadline

Repeat the live setup above in a new disposable no-NIC guest. Use the same
stock Podman subject, independent `state-live` marker, private worker and
lease checks. Require absent `rules.json`, `rules.good` and public firewall
socket before and after the test. Use just one daemon override at
`/run/systemd/system/palladium-firewalld.service.d/pause-trial-state-fixture.conf`.

```ini
[Service]
Type=exec
Restart=no
RuntimeMaxSec=30s
TimeoutStopSec=1s
ExecStart=
ExecStart=/usr/local/libexec/palladium-firewalld-pause-state-tests api::inventory::installed_pause::installed_trial_rollback --exact --ignored --nocapture
```

Reload systemd and start the service as above. Require successful exit and
the line `PASS installed State rolled back the live container trial before its deadline on the same worker`.
Discard the guest after the trial.

The test opens a private in-process v2 session scoped to policy management.
It stages one Allow Everything intent against the live target, incarnation
and rules revision. Expiry leaves the original session's change confirmable
while the worker holds its shared lease. The same worker's fresh offline
report under the exclusive lease makes the change unconfirmable. Normal
expiry must then remove it before the original monotonic deadline. The
test checks the confirmed export, rejects a late confirmation and refuses
success if recovery remains pending. The intent has no effective container
coverage. This checks State rollback only. It grants no launch authority
and makes no claim about packet enforcement.

### Acknowledge Rollback Under a Separate Lease Holder

Repeat the trial in a fresh disposable no-NIC QEMU guest with the same
worker, `state-live` marker and empty policy checks. Name the sole daemon
override `pause-ack-state-fixture.conf` in the same directory. Replace the
test name in its final `ExecStart` with
`api::inventory::installed_pause::installed_rollback_ack`. Require successful
exit and the line
`PASS installed State acknowledged rollback while the separate supervisor child held the exclusive lease`.
Discard the guest.

The test starts a separate root supervisor child from the same test
executable inside the daemon's service confinement. A private socket pair
carries challenges and replies under one deadline. Both processes check
kernel credentials, process identity, executable and service cgroup. The
child first verifies contention during sequence 1. After the worker replies
`Released`, the child acquires the exclusive lease. The daemon checks the
child's descriptor and whole-file write lock in procfs around sequence 2,
rollback and acknowledgment. Missing ownership evidence fails the test.

The daemon acknowledges the offline revision only after the trial rollback
checks pass. The child echoes the acknowledgment and holds the lease through
worker disconnect. This fixture adds no external supervisor service, public
writer, generation change, resume path or launch authority.

### Exercise One Resumed Snapshot in Isolation

Run the worker model as an unprivileged user with Unix socket support.

```sh
cargo test --locked --offline -p palladium-inventory --features fixture-watcher-resume resume
cargo test --locked --offline -p palladium-inventory --features fixture-watcher-resume \
  resumes_one_live_worker_with_two_cold_snapshots -- --ignored
```

The second check serves two identical mock Podman snapshots. Each runtime
request requires a shared lease. The controller checks sequence 2 under its
exclusive lease, replaces the generation marker and unlocks before sending
a fresh resume challenge. The same worker must return a sequence 3 snapshot
with the same target and a new inventory incarnation. It keeps its new
shared lease until the terminal exchange.

Only the separate debug feature enables
`--stream-pause-resume-exchange-fixture UID`. It requires the private
`exchange-resume` marker containing `probe` and a newline, the stock rootless
Podman socket and one binding. The worker refuses EOF or `done` in place of
the resume challenge. The model covers the reader side only. It cannot
establish daemon rollback, a new network namespace or launch authority.

### Resume the Installed Worker After Acknowledged Rollback

Use the fresh no-NIC guest setup from the installed rollback trial. Keep
the same stock subject, independent `state-live` ID, empty policy and
absent public socket. Build the debug inventory worker with
`--features fixture-watcher-resume` and stage it at the same lab path.
In the live preparation script, create `wire.DOMAIN / "exchange-resume"`
in place of `trial.MARKER` with the same private contents. Set the worker
argument to `--stream-pause-resume-exchange-fixture {uid}` in the same
inventory override. Omit the Python controller. Record the lock and
generation marker device and inode pairs with initial generation 1.

Use this sole daemon override at
`/run/systemd/system/palladium-firewalld.service.d/pause-resume-state-fixture.conf`.

```ini
[Service]
Type=exec
Restart=no
RuntimeMaxSec=30s
TimeoutStopSec=1s
ReadWritePaths=/run/palladium-watch-pause
ExecStart=
ExecStart=/usr/local/libexec/palladium-firewalld-pause-state-tests api::inventory::installed_pause::installed_rollback_resume --exact --ignored --nocapture
```

The write exception applies only to this disposable test service. The
daemon and its separate supervisor child share that confinement. The
shipped unit and the previous acknowledgment fixture stay unchanged.
Reload systemd and start the service as above. Require successful exit and
`PASS installed State resumed the same worker with a new binding after rollback and generation advance`.
Verify generation 2 at a new marker inode with the original lock inode.
Discard the guest even on failure. A failed trial may leave a staged or
advanced marker.

After rollback acknowledgment, the child atomically exchanges the marker
under its exclusive lease. The daemon verifies the new marker, writer and
offline view before authorizing unlock. Only the matching authenticated
release completion permits a fresh challenge. At sequence 3 the daemon
checks the same worker's shared lock, the new binding and rejection of the
old incarnation. The confirmed export must stay unchanged. This demonstrates
an inventory epoch change for one running subject. It grants no launch
authority and proves no namespace replacement or traffic enforcement.

## Docker phase

Start the system Docker daemon. Start a separate user Docker service with the matching Moby `dockerd-rootless.sh`, `Delegate=yes`, `DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS=--ipv6`, slirp4netns and `--exec-opt native.cgroupdriver=systemd`. Docker 26 needed `--experimental --ip6tables=true` on the user daemon. Use systemd cgroups in both engines. Retain the same fixture if the guest stayed up. After a reboot, run the preparation and counter initialization again before testing.

```sh
socket="unix:///run/user/$(id -u)/docker.sock"
sudo docker load < image.tar
docker -H "$socket" load < image.tar
sudo docker network create --ipv6 --subnet=172.26.0.0/24 --subnet=fdff:26::/64 pd131
docker -H "$socket" network create --ipv6 --subnet=172.28.0.0/24 --subnet=fdff:28::/64 pd131
python3 measure.py docker
python3 interface.py docker
```

Check the RootlessKit child namespace routes after network creation. With slirp4netns and forwarding enabled, this isolated guest lost its IPv6 default route. For this configuration only, verify the helper PID and namespace, then route just the two test addresses through the helper's IPv6 gateway. Repeat this step after a user daemon restart if the routes disappear.

```sh
child=$(cat "$XDG_RUNTIME_DIR/dockerd-rootless/child_pid")
sudo nsenter -t "$child" -n ip -6 route
sudo nsenter -t "$child" -n ip -6 route add fdab::2/128 via fd00::2 dev tap0
sudo nsenter -t "$child" -n ip -6 route add 2001:db8::2/128 via fd00::2 dev tap0
python3 measure.py rootlesskit
python3 interface.py rootlesskit
```

With those trials finished, restart the guest's system Docker service and rerun the bridge case. Check replacement at the same name and IPv4 address, host networking, a shared container network namespace and a second internal bridge.

```sh
sudo systemctl restart docker
for network in pd131 reuse host shared multi; do
    python3 measure.py docker --once --network "$network" || exit 1
done
```

## Read the evidence

Run one command at a time. Run `python3 -B -m unittest` for the unprivileged checks of the evidence criteria. Two concurrent sibling clients use different ports. Only the replacement check deliberately runs them in sequence. The first request always targets a denied address. TCP sends a synthetic ClientHello in two writes and waits for a test acknowledgement. UDP expects an echo. The receiver counts incoming SYNs and datagrams independently of the application.

- `hook` contains TCP deny, TCP allow, UDP deny and UDP allow counts for IPv4, then IPv6. The final two counters indicate that the fixture name was visible on allowed TCP packets in each family. Any zero fails the trial.
- `sink` counts TCP SYN and UDP arrivals in pairs for private IPv4, simulated public IPv4, private IPv6 and simulated public IPv6. Side 0 allows private addresses. Side 1 allows the two documentation addresses. Each allowed pair must be positive with both replies. Each denied pair must be zero with a TCP timeout and UDP permission error. Missing routes fail the trial.
- `negative` checks a missing program and a different slice's program, without detaching anything. Neither may admit the requested launch.
- `interface.py` deliberately measures a different case. An initial IPv6 SYN to an unserved test port must reach the receiver. The harness checks that it traversed guest FORWARD on a rootful bridge or guest OUTPUT on a helper path. It then attaches a drop rule to a verified rootful veth, if present, and repeats the connection. The rootful trial requires a positive drop count and unchanged receiver and forwarding counters. The rootless trial requires a second arrival through OUTPUT. Run without other link changes to avoid ambiguous observations.

Discard the guest after the run. Preparation leaves two test links, the receiver namespace and service, temporary slice holders and guest kernel pins until shutdown. Save only aggregate results. A failed trial or a missing prerequisite leaves that configuration unverified.

## Stopped rootful Podman metadata across restart and reboot

Run this observation only in the disposable QEMU guest with rootful Podman,
Netavark, systemd cgroups and the pinned image already loaded in Podman's root
store. Install the experimental adapter at
`/usr/lib/palladium/palladium-rootful` as described in the
[rootful launch fixture](../../../docs/rootful-launch.md). The probe creates a
dedicated bridge, slice and stopped test container. It uses no receiver, guard
installation, launch approval or OCI start.

From the copied `scripts/research/container-firewall` directory, run the
first two stages as root, then reboot the guest.

```sh
systemctl start podman.socket
python3 -B podman-restore-fields.py --disposable-guest prepare
python3 -B podman-restore-fields.py --disposable-guest restart
systemctl reboot
```

The restart stage restarts the Podman API service. It compares two observations
in the same OS boot and requires a changed service invocation. After reboot,
return to the copied directory and run the final comparison and cleanup.

```sh
systemctl start podman.socket
python3 -B podman-restore-fields.py --disposable-guest after-reboot
python3 -B podman-restore-fields.py --disposable-guest cleanup
```

The reboot stage checks for a new OS boot before comparing the original stopped
container. It then removes that fixture container and creates a stopped
replacement with the same name, image, bridge and launch options. The report
prints only equality results and field names, including absent fields. It
compares Docker v1 restore counterparts where Podman exposes them, including
container identity, creation, config, host config, endpoint, storage, OCI
runtime and bridge fields. Large inspection fields are fingerprinted in
root-only fixture state. The state also records resource identities for
cleanup. The comparison measures stability and replacement drift so a future
restore design can evaluate these fields.

## Check stopped publication refusals

Use separate disposable Debian 13 QEMU guests with no network adapters
(`-nic none`). Follow the setup for [Podman](#verify-one-supervised-podman-start)
or steps 1 and 2 of [Docker guard recovery](#recover-an-empty-docker-guard-after-reboot).
Leave both engines empty. Skip the launch and recovery commands.
Keep exclusive control of starts. From a root shell in the copied directory,
run only the commands for the selected guest.

For Docker 26, allow only loopback and empty local bridges.

```sh
mkdir -m 700 /root/pd138-docker-proof
python3 -B published_preflight.py --disposable-guest docker
```

For Podman 5.4.2, require only loopback.

```sh
systemctl start podman.socket
mkdir -m 700 /root/pd138-podman-proof
python3 -B published_preflight.py --disposable-guest podman
```

Require six `PASS` lines per engine. The fixture creates stopped containers
for explicit, wildcard, dynamic and automatic publication, exposure alone
and no binding. It tests `install` and also checks `podman-snapshot` on
Podman after comparing local and socket inspection. Each refusal must match
the expected static error, leave the parent empty without pins or an
attachment, and preserve the assignment and phase directories. Successful
controls require the pinned guard and its matching parent attachment.

No container starts, traffic or published replies are tested. Discard each
guest after success or failure. Run `python3 -B -m unittest test_published_preflight`
without privileges for the fixture checks.

## Verify One Supervised Podman Start

This is an opt-in, one-shot experiment for the
[supervised first start](../../../docs/rootful-launch.md#supervise-a-first-podman-start).
Use a new Debian 13 QEMU guest with no NIC (`-nic none`), only loopback, and
exclusive control of all starts. Skip the traffic trials. Stage this directory,
the pinned image from the [guest instructions](#guest) in rootful Podman's
local store, Podman 5.4.2 with Netavark, overlay, conmon, crun, systemd cgroups,
bpftool, cgroup v2 and mounted bpffs. Install the matching
[guard object](../../../docs/container-guard.md#reproduce-the-isolated-test),
rootful runtime and inventory binaries at `/usr/lib/palladium/egress.o`,
`/usr/lib/palladium/palladium-rootful` and `/usr/bin/palladium-inventory`.

Require a root-owned `/etc/palladium` writable only by root. Start with no
inventory, restore directory, storage anchor, containers, staging files or
pins. From a root shell in the copied directory, opt in explicitly.

```sh
systemctl start podman.socket
mkdir -m 700 /root/pd138-podman-proof
python3 -B podman_supervised_start.py --disposable-guest
```

For the first outbound IPv4 TCP attempts over one bridge, pass `--bridge-egress` in a fresh guest.
The fixture preflights an ordinary peer and a host gateway listener before dispatch.
The supervised init tries the denied peer first and then the allowed gateway.
The guard must count a drop and a pass, the peer must see zero subject SYNs,
and the gateway must see a subject SYN and echo the request.

The fixture provisions test approvals for one new sleeping subject. It requires
ordinary arming and direct supervisor calls to fail, then starts the dedicated
system service once. It checks the main process exit, the persistent attempt,
both phase receipts and the supervisor result. Before publishing that result,
the supervisor checks the parent guard and the effective egress program on
the running init's scope twice. After supervisor exit and before running the
status command, the fixture independently verifies the surviving conmon,
the init's PID, proc inode, network namespace and cgroup against the receipt.
It uses `bpftool` to check that the child's only effective egress program
matches the original pin. Repeated direct
requests and guard installation must fail without changing the attempt or
result. This test does not restart the controller or measure packet delivery.

The [running-init observation](../../../docs/rootful-launch.md#observe-a-running-podman-init)
must fail before the supervised start, then report `init_guard_observed` once
the supervisor has exited successfully. The fixture checks that the original
attempt and result digests survive observation. It temporarily renames the
program pin and verifies that the observation fails while the same guard
remains effective on the child. After restoring the pin it checks that
observation succeeds again. On separate disposable trials, require a
nonzero result after init exit, with an unavailable receipt, under a held
restore lock and after a reboot. Require an unchanged marker and no new
service, guard or launch records. Never detach a guard to produce a
negative observation.

Require the final `PASS`. Discard the guest after either outcome. The test
leaves the service, container, bridge, approvals, guard and attempt in place.
Never reuse or repair the fixture records. To check the fixture logic offline,
run `python3 -B -m unittest test_podman_supervised_start` without privileges.

### Correlate installed status with private observation

On a fresh guest with the same prerequisites, install the matching helper
package so both the firewall daemon and inventory socket unit are present.
From a root shell in the staged script directory, start the installed daemon
and run the one-shot fixture with its optional status checks.

```sh
systemctl start podman.socket palladium-firewalld.service
mkdir -m 700 /root/pd138-podman-proof
python3 -B podman_supervised_start.py --disposable-guest --installed-status
```

The fixture reads the installed v2 Capabilities, Workloads and Rules through
the daemon's Unix socket. It requires the exact enrolled target, an unsupported
running workload with a watcher-scoped incarnation, and coherent inventory,
rules and status revisions. The private enrollment has no corresponding
public rule. The same public view must persist through successful private
observation, `guard_unverified` while the pin is unavailable, and successful
observation after restoration. Results are compared in memory. This measures
status correlation while the existing guard remains attached. Discard the
guest afterward.

### Check a terminal private observation failure

Use the fresh offline installed-status guest above. Append `--guard-window`
to the Python command instead of either restart option. Keep the matching
daemon, watcher and Podman API running. This test uses one supervised
sleeping container and makes no policy requests that change state.

The fixture requires two matching private samples. It holds the API socket
and process handles for the daemon, init and conmon. Each sample checks
the original launch records, target and public incarnation, unchanged
confirmed policy and status, and exact effective child program. Each must
finish within 15 seconds and before 25 seconds have elapsed since the
previous sample began. The overall observation cutoff is 120 seconds
from the start request. A missed deadline, changed identity or refusal
closes that window. The fixture checks deadlines when sampling and does
not provide an independent watchdog.

The existing temporary pin rename must yield `guard_unverified` while the
child hook remains attached. After restoration, a fresh observation must
succeed and the original window must stay closed. Require the final
`PASS` and discard the guest. This tests sampled loss of evidence only.
It provides no active status, traffic attribution or recovery authority.

#### Separate lab rehearsals

These controls require separate fresh no-NIC guests and an independent
lab controller. The flag above does not perform them.

1. **Independent containment.** Before starting the sleeping fixture,
   verify a separate deny policy outside the measured cgroup and prove
   it blocks an isolated test sender. Hold that containment for the
   entire run. After two positive samples, a second restrictive egress
   filter on the fixture child should break sole-program identity while
   retaining the original guard. Require the same live init and receipts,
   an independently observed effective program mismatch and a terminal
   `guard_unverified`. This checks a mismatch. Literal loss still requires
   independent evidence of an absent hook on the same live child. Never
   detach a live guard for the test.
2. **Same-name replacement.** After two positive samples, stop and drain
   the exact fixture through the trusted owner. Preserve the approvals,
   guard and inventory binding. Replace only the disposable container
   with a stopped one of the same name and a different full ID. Require
   the old window to close, the old incarnation to become stale and the
   replacement to remain unbound. Verify unchanged confirmed policy and
   no new approval, trial or launch. Discard the guest after either result.

### Check a live inventory reconnect

Use the same fresh, offline guest recipe and append `--inventory-restart` to
the command with `--installed-status`. After restoring the pin, the fixture
validates the staged Block rule with the current public incarnation. It then
stops only `palladium-inventory.socket` and restarts it even if the outage
check fails. The installed firewall daemon and original sleeping container
stay running throughout the bounded trial.

Require the exact target and unsupported coverage before and after the
reconnect, with a new watcher and incarnation afterward. During the outage,
Capabilities and Workloads omit the inventory revision and Rules returns it
as null. Validate reports `unavailable` during the outage and `stale_target`
for the old incarnation after reconnect. The new incarnation gives the
ordinary `first_packet_unverified` refusal. Compare the confirmed policy
export, policy and status revisions, and the original private init and guard
evidence across the trial. Discard the guest after either outcome.

### Check a Live Podman API Replacement

Use a fresh guest from the installed-status recipe with stock Debian Podman
units and add `--engine-restart` to the command. This replaces the
`--inventory-restart` trial. The fixture establishes a positive baseline on
its own supervised workload, then stops only `podman.socket` and
`podman.service`. It restores `podman.socket` in a bounded cleanup step even
if the outage checks fail. The installed firewall daemon and its inventory
stream stay running throughout.

Require the same watcher to report the selected workload as `offline` with
reason `runtime_offline` and a null incarnation before restoring the socket.
The fixture holds the old socket inode open with `O_PATH` and requires a
different device/inode pair after restoration. Local and remote Podman
inspection must find the same full container ID and running init.

The same watcher must report a new unsupported incarnation. Validate rejects
the old incarnation as `stale_target` and reports `first_packet_unverified`
for the new one. Check that Rules, Status and the confirmed policy export
stay the same. The private observer must refuse with `records_unverified`
after Podman responds again. The fixture checks the original conmon, init,
network namespace, child cgroup, effective egress program, pins and launch
records without changing them or issuing another start. Discard the guest
after either outcome.

### Check a Natural Exit After Supervised Podman Start

Use the fresh offline installed-status guest and add `--natural-exit` to
the fixture command. The only supervised start runs the existing 140-second
sleep. Require a positive private snapshot, the original effective child
program and an unsupported live public incarnation before the fixture waits
on the held init process handle. Let the workload finish naturally within
the 200-second trial deadline.

Local and remote Podman must report the original full ID and start time,
zero exit code and no running init. The same installed watcher must report
the original target as `offline` / `container_stopped` with a null
incarnation. Validate must return `stale_target` for the old incarnation,
and private observation must return `init_unverified`. Require the same
parent cgroup and pinned egress program on the now-empty parent. The launch
records, Rules, policy status and confirmed policy export must match the baseline.
This fixture samples the transition through normal completion and leaves
the original records and guard in place. Discard the guest after either
outcome.

For a quiet guest with at most 256 retained entries, also pass
`--check-activity` with `--installed-status --natural-exit`. The fixture
opens a local session scoped to `activity.read` and reads one complete
unfiltered page before validating the live incarnation. After the old
incarnation returns `stale_target`, require the same generation and
identical redacted records except for generic host Network changes.

Polling the host LAN routes can record a change as the bridge comes up
or goes down. This fixture allows at most two such observations. Each
must advance the scoped sequence and the Status `activity_sequence` by
one. All other Status fields stay fixed. Starting from the original
cursor, read one journal step per increment of the Network count. Each
step must return the same current Network row as the retained page,
with no target or destination. Reject deletions, resets and unexplained
cursor movement. A final empty read must leave the cursor unchanged.

The fixture closes the session and prints no records, tokens or cursors.
It compares local history at the two observations. It does not establish
the cause of a host route change or attribute traffic to a container.

### Check a stopped Podman replacement in installed Workloads

Use a fresh disposable Debian 13 QEMU guest with no NIC, only loopback and
empty IPv4 and IPv6 main routing tables. Install the matching helper package
and stock Podman 5.4.2. Preload the [pinned image](#guest) into the rootful
Podman store. Start with no existing containers, no
`/etc/palladium/firewall-inventory.json` and no pending policy trial. Copy the research scripts into the guest and
run from their directory in a root shell.

```sh
systemctl start podman.socket palladium-inventory.socket palladium-firewalld.service
mkdir -m 700 /root/pd138-podman-replacement
python3 -B podman_stopped_replacement.py --disposable-guest
```

The fixture creates a never-started container with `--network=none`, stages
one binding to its exact full ID and reads the stopped target through the
installed authorized v2 API. It removes only that verified fixture ID and
creates another stopped container with the same name and image. The original
binding file stays in place. With the same watcher and a fresh inventory
revision, Workloads must show the old target as `offline` / `missing_container`
and a distinct target as `offline` / `unbound`, both with null incarnations.
Rules, Status, confirmed Export and the Activity generation and sequence must
stay unchanged. The fixture makes only read requests to the daemon. Discard
the guest after either outcome, including the remaining stopped container
and staged binding. Check the fixture logic locally with
`python3 -B -m unittest test_podman_stopped_replacement`.

## Check Podman Guard-Only Recovery Across Two Boots

This is a test specification for a separate offline harness. The regular
[one-shot test](#verify-one-supervised-podman-start) expects a completed
launch, which is deliberately ineligible for recovery. Use its prerequisites
and a fresh, writable QEMU overlay for each case. Keep external networking
disconnected. Use the same binaries on both boots.

1. In boot A call `require_guest()`, set umask `077`, generate a fresh
   16-byte nonce in lowercase hex and call `prepare(nonce, parent)` from
   `podman_supervised_start.py` with `parent = f"palladium{nonce}.slice"`.
   Install and verify the empty guard as in `main()`. Record the original
   boot ID, full ID, parent and approved file digests outside the service.
2. From a separate guest observer watch the protected staging directory
   for publication of `<id>.podman-client`. Start the exact dedicated
   supervisor service once. Interrupt that test service as soon as the
   client record appears. Require the genuine synced v2 attempt, no
   `podman-create` claim, no result or pending result, and the original
   never-started state. If the observer misses the window, discard the
   trial. Never manufacture a marker or edit an approval. Save the marker
   digest. Require same-boot recovery to fail and preserve all records.
3. Reboot the same overlay. Require a different kernel boot ID, the same
   approval and marker digests, the exact stopped inventory binding, no
   launch records in the new boot directory and no existing pins. Once
   the local API is ready, follow the
   [manual staging and recovery steps](../../../docs/rootful-launch.md#recover-an-empty-podman-guard-after-reboot).
   First require refusal with the old boot ID. With the new boot ID require
   success, the expected pinned program on the parent and `populated 0` in
   `cgroup.events`. Confirm that all eight guard counters remain zero.
4. Recheck the marker digest and exact staged bytes. Verify no tickets,
   phase files, result or workload start. Repeat recovery and require
   refusal. Require refusal of ordinary arming, fresh guard installation
   and an explicit new supervised start in a fresh controller. Verify
   the original marker and guard remain unchanged.

On separate disposable copies, require refusal for an old v1 marker,
a completed or pending result, changed inventory, replaced subject,
missing staging, an occupied slice and a stale phase record. Recheck the
normal v2 first-start fixture and the ordinary unenrolled Podman and Docker
fixtures separately. Retain only aggregate test observations and discard
the guest after each case.

### Recover an Interrupted Packaged Podman Enrollment

Use a separate offline guest with the packaged Podman prerequisites and the
same file system on both boots. Prepare the empty fixture directory
`/root/pd138-podman-proof`. Run the first phase as root.

```sh
python3 -Bu podman_release_start.py --redundant-guard --interrupt-for-recovery
```

The fixture interrupts the exact systemd owner after publication of its
version 4 attempt, checks that the workload never started, and requires
same-boot recovery to fail. Reboot after the first PASS line. Reuse the
persisted local firewall rules, candidate helper and enrollment files.
Mount bpffs and start `podman.socket`, `palladium-inventory.socket`, and
`palladium-firewalld.service` before starting the second phase.

```sh
python3 -Bu podman_release_start.py --recover-after-reboot
```

Require the second PASS line. The test refuses the old boot ID, an existing
or pending phase record, a changed firewall rule and a byte-identical
receipt on a different inode. It then
verifies the empty guard on the original workload, unchanged enrollment
records, absent launch state and refusal of a repeated recovery. Discard the
guest after the trial.

### Recover a Reconciled Packaged Podman Stop

Use a fresh offline guest. Complete the packaged launch, reconcile its stop,
and seal the stop with the existing redundant guard still attached.

```sh
python3 -Bu podman_release_start.py --redundant-guard --seal-stopped
```

For the separate successor case, add `--restart`. Reboot the same guest and
run the `--recover-after-reboot` phase above. The fixture checks the exact
original finish time, refuses missing or pending seals, checks an altered
finish time, and verifies empty guard recovery with the existing attempt
and result. A same-boot restart request using the historical completion
must be refused after reboot.

## Check Supervised Docker Start Outcomes

Use a separate disposable guest with the same prerequisites and isolation as
steps 1 and 2 of [Docker guard recovery](#recover-an-empty-docker-guard-after-reboot).
Remove all network adapters and default routes. Keep the local Docker bridges.
From the copied directory as root, run the single-boot test once.

```sh
mkdir -m 700 /root/pd138-docker-proof
python3 -B docker_guard_recovery.py --disposable-guest supervised-start
```

Require both `PASS` lines. Each subject has its own enrollment and guard.
The first command runs `/bin/true` and requires a clean `exited` observation.
The second runs `sleep 180` and requires `running` with the original program
as the only effective egress hook on that init's scope. Both must retain a
completed attempt with no outstanding phase files. Exact request replay
returns the recorded outcome. The clean-exit trial also removes the drained
container and retires its guard while retaining the completion record. This
tests one observation during each
[supervised start](../../../docs/rootful-launch.md#experimental-supervised-start).
Discard the guest after either success or failure.

### Check First TCP Egress Through the Docker Supervisor

Use a fresh offline guest with the same Docker prerequisites. For this test,
create the empty `pd131` bridge on `198.18.138.0/29` with gateway
`198.18.138.1`. Run from the copied research directory as root.

```sh
mkdir -m 700 /root/pd138-docker-proof
python3 -B docker_supervised_egress.py --disposable-guest
```

The managed subject tries the denied bridge peer first and then the allowed
host gateway. The effective guard must count a TCP drop and a pass. The
independent receiver counters must show zero subject SYNs at the peer and
at least one at the gateway. Replay must preserve the running process and
guard. Retirement must leave the original receiver running. Discard the
guest after either outcome.

For the dual-stack case, use a different fresh guest. Create `pd131` with
IPv4 subnet `198.18.138.0/29` and IPv6 subnet `fd38:138::/64`, with gateway
addresses `198.18.138.1` and `fd38:138::1`. Pass `--dual-stack` to the same
fixture. Both host and peer receivers must answer unguarded readiness
probes over both transports and families before launch. The supervised
subject must see a refused peer and a responding gateway for each family
and transport. Check all eight guard counters and zero first-packet
arrivals at the denied peer. The case uses separate observer tables for
the exact subject addresses and removes them at teardown.

## Check Completed Docker Records Across Reboot

Use a fresh disposable and disconnected guest with the same Docker prerequisites.
Restart the guest's Docker daemon once after creating the approved local bridge
and before enrolling the one fixture subject. Run the first command and require
its final `PASS` before rebooting the same writable snapshot from its console.
Use the same binaries on both boots.

```sh
mkdir -m 700 /root/pd138-docker-proof
python3 -B docker_guard_recovery.py --disposable-guest completed-prepare
# After a real reboot of the same snapshot:
python3 -B docker_guard_recovery.py --disposable-guest completed-after-reboot
```

The fixture runs the approved `/bin/true` subject once and retains a private
snapshot of its exact completion, seal, enrollment and stopped metadata
digests. The second boot requires the same protected inode identities and
bytes before using ordinary staging and guard restoration. On both boots,
it verifies the bound empty parent and its frozen IPv4 and IPv6 Block policy.
Only a deliberate request with a fresh ID and the exact predecessor can
start the successor. Historical replay and delayed requests must preserve the
observed start and leave no boot-local launch records. After the successor
exits, the trusted fixture operator removes the exact stopped workload and
retires its guard. The completion record stays in place.

The fixture stops if an earlier prerequisite fails. If the sealed projection
differs after the initial exit or on reboot, it reports
`DOCKER_COMPLETION_METADATA_UNVERIFIED` with the sample phase and fixed field
labels. If HostConfig differs, the fixture classifies changes to a fixed list
of fields as added, removed, null or different. Changes outside that list
are grouped under `host_config.other`. The report contains no values or
unlisted keys. Preserve the original protected records and discard the guest without
trying a successor. Leave metadata values, bridge settings and approval
records intact.

## Recover an Empty Docker Guard After Reboot

Use a fresh, isolated [QEMU guest](#guest) solely for this test. Never run the
fixture on a host or in an existing deployment. Keep exclusive control of
Docker, the filesystem and all launches. Only the system Docker engine and its
local store are needed. The test writes inventory, approvals, attempts and
kernel pins and creates two containers. Discard the whole guest after success
or failure. Do not repair, remove or reuse its records.

1. Copy this directory into the guest. Install the Palladium guard object
   from the [guard test](../../../docs/container-guard.md#reproduce-the-isolated-test)
   and the matching [rootful runtime](../../../docs/rootful-launch.md#reproduce-in-a-disposable-guest)
   and inventory binaries at `/usr/lib/palladium/egress.o`,
   `/usr/lib/palladium/palladium-rootful` and `/usr/bin/palladium-inventory`.
   Use root-owned files and a root-owned `/etc/palladium` directory, writable
   only by root. Leave the inventory and restore paths absent.
2. Use Debian 13 with systemd, bpftool, cgroup v2 and bpffs mounted on each
   boot. Start Docker 26 at `/run/docker.sock` with systemd cgroups, overlay2
   and the extra `palladium` runtime. Keep the default runtime unchanged.
   Load the pinned image and create the system `pd131` bridge from the
   [Docker phase](#docker-phase). Restart Docker in the disposable guest
   once after creating the bridge, before creating or enrolling either
   subject. A newly created dual-stack bridge's reported IPAM configuration
   can change on the first daemon reload. Recovery requires the exact
   approved observation. Start with no containers or pins. Skip the
   traffic trials and disconnect external networking.
3. From a root shell in the copied directory, opt in once and prepare the test.

   ```sh
   mkdir -m 700 /root/pd138-docker-proof
   python3 -B docker_guard_recovery.py --disposable-guest prepare
   ```

4. Require the first `PASS`. Reboot the guest from its console. Once Docker
   and bpffs are ready, return to the same directory as root and run the
   second stage.

   ```sh
   python3 -B docker_guard_recovery.py --disposable-guest after-reboot
   ```

The first case models a controlled interruption before a Docker request using
a synthetic v1 attempt for a newly created subject. The second uses a real
failed supervised start in the new format with a missing executable. Both
must refuse same-boot recovery and preserve their original attempts through
reboot. Only the controlled v1 case tests successful
[guard recovery](../../../docs/rootful-launch.md#recover-only-the-empty-docker-guard).

The second `PASS` requires a changed boot ID, refusal with missing staging or a
stale boot ID, and a single egress hook matching the pinned program on the
empty slice. Duplicate installation and ordinary launch must fail. Both
subjects must remain stopped with unchanged attempts and no launch records.
This test cannot prove that Docker has no queued requests or authorize a retry.

## Verify Rootless Podman Image Acquisition

Use an offline disposable Debian guest with the existing guarded-create
fixture, Podman 5.4.2, an empty owner 1141 image store, and the debug rootless
and inventory binaries. Place `podman_acquisition_fixture.py` next to
`rootless-owners.py`. After the host imports the original fixture image into
its rootful store, call `acquire(owner)`. It fetches a distinct synthetic
image by digest from a temporary loopback TLS registry, verifies the OCI
manifest, config and layers, then checks the actual imported image in the
owner's conventional store.

Use the returned image ID and manifest digest in the guarded-create approval.
Call `acquisition.publish(plans, approval_bytes)` with the exact already
staged approval. Set the debug v2 plan's `acquisition_sha256` to the returned
fingerprint. The approval and protected record both belong to the disposable
guest. The fixture writes one receipt exclusively and has no standalone CLI.

First try a wrong record fingerprint and a record with the correct fingerprint
that names a different approval. Both must refuse before intent and leave
the container list empty. Then verify the genuine record produces a stable
guard receipt, two stopped observations, zero egress counters, and an
unchanged receipt on duplicate submission. Never request a start. These
observations verify the existing experimental producer and consumer. They do
not establish production repository admission.

The fixture's offline checks run with
`python3 -m unittest discover -s scripts/research/container-firewall -p test_podman_acquisition_fixture.py`.

To exercise the host-root verifier, use `acquisition.stage_origin(plans, approval_bytes)`
after the import instead of publishing the final record in the fixture. Run
`research-verify-podman-acquisition UID INSTANCE REPOSITORY` with the exact
approval on standard input and the initial v2 guarded-create plan staged without
`acquisition_sha256`. After a successful check, use the digest of the resulting
`UID.podman-acquisition.json` record in the guarded-create plan. The verifier
reads local files and the pinned Podman endpoint. The fixture owns the HTTPS
connection.

For the rootful experiment, stage the same documents using
`acquisition.stage_rootful_origin(restore, full_id, persistent_approval)`.
Here `persistent_approval` is the 32-byte digest for the exact sealed assignment,
baseline, store anchor and inventory. Run
`podman-publish-stopped-acquisition FULL_ID` to verify the stopped workload and
publish its acquisition record. Use `podman-verify-stopped-acquisition FULL_ID`
to check the published record again.
