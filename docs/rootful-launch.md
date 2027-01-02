# Rootful OCI launch interlock

`apps/rootful` is a Linux adapter for the [preinstalled cgroup guard](container-guard.md). It exercises a narrow path through Docker and Podman in an isolated guest. It is outside the desktop and firewall packages. Keep restrictive container policy unavailable in the public API pending the remaining [#138](https://github.com/atb00ker/palladium/issues/138) lifecycle work.

## Trust and scope

The host administrator controls the system manager, initial namespaces, runtime binaries and sockets, network, storage directories and assignment. Anyone able to change the engines or access their privileged sockets is part of that trust boundary. The supervisor must own all lifecycle operations and preserve a dedicated parent. The adapter does not protect against a hostile administrator.

The test uses one approved bridge, an overlay image, no additional mounts or devices, a private IPC namespace, no capabilities, no new privileges and no automatic restart. Health checks, interactive sessions, published ports, shared namespaces, extra socket descriptors, exec, restore and combined OCI run are outside the profile. A Docker network setup hook must match the running system dockerd and the expected container. Podman uses a private network namespace and keeps conmon outside the guarded parent.

Only select this runtime explicitly on disposable managed containers. Keep the system's normal runtime as the default. The fixture uses no in-container helper. It exercises no existing deployments, published services or application firewall settings.

## Packaged rootful Podman enrollment

The Linux helper package supplies the rootful adapter and guard objects.
Enrollment is an opt-in first-launch path for an administrator-controlled
Podman 5.4.2 container on one Netavark bridge. It requires systemd with
`busctl`, cgroup v2, mounted bpffs, bpftool, crun, conmon, a root-owned Podman
socket, and a confirmed address or CIDR rule in the local firewall daemon.
Use this path on an isolated host for supervised starts. The package keeps
the container service disabled for automatic activation and preserves the
engine's default runtime.

1. Follow [stopped Podman preparation](#compare-a-stopped-podman-store) to
   provision the independently approved assignment, store anchor, and Podman
   baseline. Include the canonical `image_repository` and the matching
   confirmed rule in the assignment. Prepare the dedicated empty systemd slice
   and stage the same assignment in `/run/palladium-rootful` as described below.
   Leave guard installation to enrollment.
   To test the redundant guard on a fresh parent, select
   `"guard_profile":"redundant"` in the approved assignment before taking the
   snapshot. Admission checks both attached hooks and the dispatcher's bound
   policy on the requested container's cgroup.
2. Obtain the raw manifest and image configuration from the independently
   verified repository. In `/etc/palladium/rootful-restore`, write them as
   `<full-id>.podman-origin-manifest.json` and
   `<full-id>.podman-origin-config.json` with a separate root-owned
   `<full-id>.podman-origin.json` acquisition authority, all mode `0600`.
   The authority records `version: 1`, the verified `repository`, the
   `manifest_digest`, and the 32-byte `approval_sha256` array. The approval is
   SHA-256 over `palladium.podman.approval.v2` followed by the raw SHA-256
   digests of the approved assignment, Podman snapshot, store ID and inventory
   configuration, in that order. Keep the repository from the independent
   acquisition. Matching bytes or a local tag alone cannot prove its origin.
3. As root, run `/usr/lib/palladium/palladium-rootful podman-enroll
   <sha256:manifest-digest> <full-id>`. The adapter verifies the stopped
   subject and the confirmed rule, attaches the guard, and publishes the
   receipt. It prints a complete systemd unit on success. Capture it in a
   private temporary file and install it as a new
   `/etc/systemd/system/palladium-podman-<full-id>.service` only after a
   successful command. Run `systemctl daemon-reload`. Keep the unit disabled
   for automatic activation.
4. Start that unit explicitly for the first-launch test. Use the
   [owner-loss verification](#observe-init-exit-after-owner-loss) to check
   the original workload. The unit is tied to the enrollment boot and the
   supervisor consumes the launch authority. Preserve the records and guard
   if enrollment or launch fails. Establish an exact stopped result before
   any cleanup.

After owner loss, Podman can still display the original workload as running
when its init and monitor have both exited. On the enrollment boot, run
`/usr/lib/palladium/palladium-rootful podman-reconcile-stopped <boot-id> <full-id>`
as root. Use the boot ID from `/proc/sys/kernel/random/boot_id`. The command
requires the original completed launch and an empty, unchanged guarded cgroup.
It reconciles Podman's state and verifies the stopped instance through both
local and socket inspection. The original launch barrier remains active.
For a redundant guard, reconciliation can also report a predecessor reference
when the stopped deployment matches both the original bridge configuration and
the configuration Podman generated during the preceding verified launch.
To start it again, pass that reference to
`/usr/lib/palladium/palladium-rootful podman-authorize-restart <boot-id> <predecessor> <full-id>`,
then start the installed service explicitly. The short-lived approval is tied
to the completed attempt. After it is consumed, the old reference expires
and the original phase records remain available for inspection.

### Opt in to a confirmed image policy for supervised launches

For an experimental rootful Docker or Podman assignment, set `image_repository` to
the canonical name, such as `docker.io/atb00ker/palladium`. Use the exact
IPv4 and IPv6 address or CIDR rule from the confirmed Palladium policy as
the assignment's `rule`. The existing guard accepts these destinations.
Hostname enforcement remains unavailable on this path.

The supervisor verifies the exact stopped workload and repository before
starting the launch attempt. The dispatcher and OCI create and start
callbacks require an enabled local firewall, a coherent policy revision
and the same confirmed rule. Changes or an unavailable daemon leave
starts inhibited. The callbacks query the firewall daemon without querying
the engine. Use the supervised entry points for this option. Ordinary OCI
starts cannot use it. This experiment does not update a running guard
when policy changes. Disposable Debian 13 guests verified supervised first
egress and a fresh one-use Podman restart, and a supervised Docker successor
after reboot.

## Stopped port checks

For both engines the adapter requires exactly `HostConfig.PortBindings = {}`
and a Boolean `HostConfig.PublishAllPorts = false`. Docker 26 can defer
automatic publication until start and leave the stopped map empty. Podman
5.4.2 showed assigned bindings in both local and socket inspection for the
same [disposable publication test](../scripts/research/container-firewall/README.md#check-stopped-publication-refusals).
Exposure alone is compatible with the empty map and false flag.

If an otherwise matching stopped container requests publication, omit
`--publish` and `--publish-all` when creating a new test subject.
The refusal prints no addresses or ports. Missing or malformed publication
fields and unfamiliar binding formats still fail the generic isolation check.

Inhibit starts before an upgrade. Stop old controllers and reconcile
outstanding approvals and runtime operations. Use one reviewed binary
set throughout a trial. The stopped checks do not revoke earlier approvals
or recheck a running workload.

## One explicit start without enrollment

1. A trusted host supervisor creates an empty slice and a stopped container, then approves its full ID, image digest, engine, verified target, network, fresh parent nonce, policy generation and address rule. The fixture uses synthetic targets. It writes the [assignment](../scripts/tests/rootful-guard.py) to `/run/palladium-rootful/<id>.json` as root with mode `0600` under a root-only `0700` directory. This is transient test state. A production supervisor still needs independent confirmed storage and verified inventory binding.
2. The supervisor calls `palladium-rootful install <id>` once. The adapter checks the stopped container using a fixed client and a pinned root-owned local Unix socket with a root peer. It verifies the configured engine, runtime, placement, network and isolation options before installing a dedicated guard.
3. For each start, the supervisor calls `palladium-rootful arm <id>`. The adapter inspects the stopped container again and requires an empty, guarded parent. One approval lasts at most 120 seconds of boot time. The supervisor can use `cancel <id>` while the parent remains empty.
4. The engine invokes the adapter as its OCI runtime. The adapter consumes the approval, checks the exact create arguments, bundle, hooks, mount sources, process restrictions, guard, engine socket and assignment, then delegates only OCI create. A failed operation consumes its approval.
5. The initial process is now present and paused. The adapter verifies its runtime state, private network, cgroup, capability masks, lack of socket descriptors and no-new-privileges bit. It records the bundle digest, PID and proc and cgroup inodes. Podman's network namespace must match the selected namespace file.
6. On the separate OCI start, the adapter consumes this second record. It verifies the same bundle, initial process, placement, guard, assignment, deadline and engine socket before delegating start. An extra start requires fresh approval. Pins remain across wrapper exit.
7. For removal, the supervisor must inhibit starts, drain the workload and sockets and remove the container. Run `palladium-rootful retire <id>` before stopping the empty slice and removing its assignment. A failed or interrupted launch needs reconciliation by the trusted supervisor. Never remove a live guard to make a retry pass.

Both the ordinary and supervised paths check the paused init after OCI create
and again before OCI start. The adapter opens the exact root-owned child
under the dedicated slice, `docker-<full-id>.scope` for Docker or
`libpod-<full-id>.scope/container` for Podman. It requires the recorded
cgroup inode and exactly one effective egress program matching the pinned
parent guard. It verifies the parent attachment and frozen policy on both
sides of that query and rechecks the process and placement. An extra
inherited egress filter, a missing program or an unavailable effective
query blocks launch. Preserve the guard and reconcile any interrupted
attempt. These checks cover launch only.

The launch mutex is the assignment file lock. The supervisor must serialize assignment changes and lifecycle operations with that lock. Treat missing records, an engine change, lost containment or a reboot as a reason to block launches and re-establish approved state. The adapter cannot stop a running workload by itself on loss of containment. Active policy replacement, service recovery, published replies, additional network topologies and full engine lifecycle coverage remain open.

## Experimental empty guard restore

This opt-in Docker experiment stages an explicitly enrolled assignment and restores an empty guard for one exact stopped container on a dedicated local bridge. The host supervisor supplies the independently approved assignment, fixed runtime registration, existing full container ID and the same dedicated empty systemd slice. The assignment must name a configured inventory `instance` and the opaque container target for a [rootful Docker binding](container-inventory.md#require-a-specific-rootful-engine). The adapter runs the fixed `/usr/bin/palladium-inventory --verify-rootful-stopped-binding docker` check before sealing and on each stopped seal verification. A missing verifier, an unbound target or an assignment without an instance blocks the operation. A Docker assignment naming an instance cannot use plain `arm`. The restore commands below leave the container stopped and issue zero launch permits. This experiment provides no automatic boot ordering and has no API or policy integration.

Provision `/etc/palladium/rootful-restore` and `/run/palladium-rootful` as root with mode `0700`. The persistent files are root-owned with mode `0600`. The restore commands serialize per container ID on a separate persistent `<full-id>.lock` file. Keep that lock in place while any restore operation may run. Boot-local launch operations continue to lock the transient assignment inode.

- `seal-restore <full-id>` checks the stopped container, verifies the existing empty guard and writes an exclusive, durable intent to `/etc/palladium/rootful-restore/<full-id>.json`. The record stores the complete binding, image ID, exact assignment digest and a digest of inspected metadata. The metadata includes the Docker engine ID, server version, cgroup and storage settings, custom runtime registration, container name and creation time, container and host configuration, and the bridge ID and settings. The fingerprint excludes live peer lists and engine counters. The file contains no container environment or command values.
- `seal-docker-26-restore <full-id>` opts in to a version 2 seal on Docker 26.1.5+dfsg1 with cgroup v2 and an unsupported OOM-kill toggle. It validates the measured before-start and after-exit combinations of the toggle, pinned bridge and Docker-derived DNS names for the approved subject. All other metadata remains exact. Existing version 1 seals retain exact matching.
- `enroll-restore <full-id>` checks the existing seal against the exact locked assignment and current stopped Docker metadata, then publishes the raw assignment bytes to `/etc/palladium/rootful-restore/<full-id>.assignment`. It refuses to overwrite an existing enrollment. Enrollment disables plain `arm` for this subject. Use [supervised start](#experimental-supervised-start) for an explicit Docker start after enrollment.
- `stage-restore <full-id>` requires the persistent assignment and a current seal. With Docker available, it revalidates the stopped container and publishes the exact assignment bytes to `/run/palladium-rootful/<full-id>.json`. An idle existing assignment with identical bytes can be reused. A divergent file, a launch record or an interrupted staging file blocks staging.
- `restore-guard <full-id>` requires the durable seal and an exact match to the current assignment and stopped metadata. It calls the same kernel installer used by `install`, which refuses any preexisting pin directory, occupied parent or existing attachment. The adapter then verifies the empty attachment and rechecks the intent, assignment and stopped metadata before returning success.

The seal, enrollment and staged assignment are published exclusively after syncing the file, then the containing directory is synced. Interrupted publication can leave a root-only `.pending` file. If a command fails or the enrollment becomes stale, inhibit starts before reconciling persistent records, the boot-local assignment, and the actual pins, cgroup and attachment. The experiment leaves any created pins in place for reconciliation.

Use the following procedure only in a disposable guest with the existing rootful Docker runtime configuration, preloaded guard image with ID `1acc583eae14dc672aeab2274861c1283ed5a631556b4417169588d4328a7f7a`, `pd131` bridge, bpffs mount and installed egress object. Use a root shell in that guest. Install the matching inventory binary at `/usr/bin/palladium-inventory` first. Use a fresh guest without an existing inventory configuration. The example creates an exclusive configuration for this disposable subject only.

```sh
set -eu
runtime=/usr/lib/palladium/palladium-rootful
proof=/root/pd138-restore-proof
image=1acc583eae14dc672aeab2274861c1283ed5a631556b4417169588d4328a7f7a
mkdir -m700 "$proof"
test -d /etc/palladium || mkdir -m755 /etc/palladium
install -d -m700 /etc/palladium/rootful-restore /run/palladium-rootful /sys/fs/bpf/palladium
nonce=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
unit=palladium$nonce.slice
systemctl start "$unit"
id=$(docker create --pull=never --name "palladium-restore-$nonce" \
  --network=pd131 --ipc=private --cap-drop=ALL --security-opt=no-new-privileges \
  --cgroup-parent="$unit" --runtime=palladium "$image" /bin/true)
umask 077
python3 - "$id" "$image" "$nonce" > "/run/palladium-rootful/$id.json" <<'PY'
import json
import subprocess
import sys

container, image, nonce = sys.argv[1:]
instance = "docker-main"
binding = dict(deployment="restore-proof", container_id=container)
engine = dict(id=instance, runtime="docker", socket="/run/docker.sock",
              owner_uid=0, bindings=[binding])
with open("/etc/palladium/firewall-inventory.json", "x") as config:
    json.dump(dict(version=1, instances=[engine]), config)
report = json.loads(subprocess.check_output(["/usr/bin/palladium-inventory"]))
target, = [row["target"] for row in report["workloads"]
           if row["instance"] == instance and row["reason"] == "container_stopped"]
print(json.dumps(dict(engine="docker", instance=instance, container_id=container, image_id=image,
    target=target, nonce=list(bytes.fromhex(nonce)),
    network="pd131", generation=1, rule=dict(mode="block", sites=[]))))
PY
printf '%s\n' "$id" > "$proof/id"
printf '%s\n' "$nonce" > "$proof/nonce"
cat /proc/sys/kernel/random/boot_id > "$proof/boot-id"
"$runtime" install "$id"
"$runtime" seal-restore "$id"
"$runtime" enroll-restore "$id"
systemctl reboot
```

After the guest returns, use a root shell again and wait for the local Docker service. Pin state and the boot-local assignment should be absent. Recreate the dedicated empty slice, then stage the enrolled assignment before restoring.

```sh
set -eu
runtime=/usr/lib/palladium/palladium-rootful
proof=/root/pd138-restore-proof
id=$(cat "$proof/id")
nonce=$(cat "$proof/nonce")
unit=palladium$nonce.slice
assignment=/run/palladium-rootful/$id.json
pins=/sys/fs/bpf/palladium/$nonce
refuses() {
  if "$runtime" "$1" "$id"; then
    printf 'Expected %s to be refused\n' "$1" >&2
    exit 1
  fi
}
test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat "$proof/boot-id")"
test "$(docker inspect --format '{{.State.Status}} {{.State.Pid}}' "$id")" = 'created 0'
test ! -e "$assignment"
test ! -e "$pins"
refuses restore-guard
install -d -m700 /run/palladium-rootful /sys/fs/bpf/palladium
systemctl start "$unit"
umask 077
printf ' ' > "$assignment"
refuses stage-restore
test "$(cat "$assignment")" = ' '
test ! -e "$pins"
rm "$assignment"
"$runtime" stage-restore "$id"
"$runtime" stage-restore "$id"
cmp "$assignment" "/etc/palladium/rootful-restore/$id.assignment"
test ! -e "$pins"
mkdir -m700 "$pins"
refuses restore-guard
rmdir "$pins"
"$runtime" restore-guard "$id"
refuses restore-guard
cg=$(systemctl show "$unit" -p ControlGroup --value)
bpftool -j cgroup show "/sys/fs/cgroup$cg"
test "$(docker inspect --format '{{.State.Status}} {{.State.Pid}}' "$id")" = 'created 0'
test ! -e "/run/palladium-rootful/$id.armed"
test ! -e "/run/palladium-rootful/$id.created"
```

Use a fresh fixture for each additional drift check. Before restore, rename the stopped container, remove and recreate it under its original name, or start a harmless transient host service in the dedicated slice. Require a failed restore and no new pins. The release acceptance of [#138](https://github.com/atb00ker/palladium/issues/138) remains open, including Podman restore, a production supervisor with configured inventory binding, active-flow and policy transitions, and reboot and daemon-recovery coverage.

## Experimental supervised start

Use this command only for the exact Docker v1 enrollment above. It requires the same trusted host, exclusive administrator control of lifecycle operations, a stopped subject, matching seal, staged assignment and verified empty guard. Use the same binary for the administrator and OCI callbacks. Keep the supervisor and Docker runtime in the same host PID namespace with access to each other's root-owned process descriptors. A Docker invocation from a second administrator can race for the same subject's one-use permit. The experiment assumes the supervisor owns that engine operation exclusively.

In the disposable guest, continue the post-reboot example after the empty guard checks. The command starts the workload once. The sample image runs `/bin/true`, which may already have exited by the time Docker reports the result.

```sh
refuses arm
request=$(openssl rand -hex 32)
"$runtime" supervised-start "$request" initial "$id"
"$runtime" attempt-status "$id"
for phase in armed created started; do
    test ! -e "/run/palladium-rootful/$id.$phase"
done
docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$id"
```

Choose a fresh nonzero request ID of 64 lowercase hexadecimal digits and retain it before issuing the command. Use `initial` for newly enrolled subjects that have never attempted a supervised start. An absent marker from older software cannot establish whether a historical launch completed. Use one reviewed binary set for administrator commands and OCI callbacks. Inhibit starts and reconcile older controllers before replacing them.

The supervisor holds the per-container restore lock and an exclusive lock on the active root-only `<id>.attempt` file across both OCI phases. Before issuing one ticket it syncs the versioned record and its directory. The record binds the request, its predecessor, the boot, exact enrollment and seal. Each callback requires the current active record, original live supervisor descriptor and lock, assignment, engine socket, deadline, guard and placement. Only the supervised OCI start waits for runtime success and produces a boot-local `.started` receipt.

After Docker returns successfully, the supervisor requires that receipt, a changed start time and a verified guard. For `running`, it holds a pidfd for the receipt's init and checks that the parent's pinned program is the sole effective egress program on the exact child scope. On both sides of the first guard check it requires a live init, matching process and cgroup inodes, the exact cgroup path and identical Docker inspect records through the pinned socket. It keeps the same pidfd through the final receipt checks and publishes completion at the same protected attempt name.

The supervisor compares each observed guard with the program seen at initial admission. It repeats the comparison on the live child or the exited workload's parent just before publishing completion. A mismatch leaves the attempt unresolved and keeps repeat starts inhibited. These checks establish identity at the observed points in the launch.

The supervisor reports `exited` for a clean, finished exit with no live PID. If the init disappears during the initial pin or placement observation, the supervisor can inspect the same start once more for a clean exit. Once the live placement matches, a guard failure, changed record or lost init leaves the attempt unresolved. It never retries the start. Both results describe only the observation made during that command.

An exact replay using the same request ID and predecessor can return `replayed running` or `replayed exited` for the current completed request. A replay issues no Docker request. To deliberately start the exact stopped subject again, choose a fresh request ID and use the exact completion token printed by `attempt-status` in place of `initial`. The command verifies and syncs the completion independently before applying all current admission checks. A superseded predecessor refuses the request. The token describes a recorded outcome and carries no launch authority by itself.

After the operator drains and removes the workload, `retire` can verify the completion, persisted approvals, idle assignment and empty original guard. It keeps the completion record. Older adapters refuse to use the new marker, including after downgrade.

An interrupted or uncertain launch can leave a durable attempt marker and boot-local tickets. The marker blocks subsequent launches and ordinary restore commands, including after reboot. A timeout does not stop Docker or the workload. Inhibit all starts and have the trusted administrator stop and drain that exact subject, resolve outstanding engine requests, inspect the guard and reconcile the records before any further use. Preserve existing pins. Discard disposable fixtures after failure. The command supplies no continuous monitoring, automatic stop on guard loss or automatic recovery. Changes to Docker metadata can invalidate a previously accepted v1 seal.

### Inspect a blocked attempt

As root, run `palladium-rootful attempt-status <full-id>` to inspect one supervised Docker subject. The first word of the output is a status code. Exit zero means the command printed its observation. No result authorizes a retry or the removal of any file.

| Code | What to check |
| --- | --- |
| `no_marker` | No attempt marker was visible in the protected restore directory. Check the actual workload separately. |
| `busy` | Another operation holds a required lock. Inspect again when it completes. |
| `records_unverified` | Check the restore directory, existing lock and attempt record for unsafe, incomplete or changed state. |
| `completion_observed` | A completion and its token are visible. A new operation must check and sync the exact record independently. |
| `armed_record`, `created_record`, `started_record` | A boot-local phase file remains. Its presence does not establish a valid permit, a live process or a completed launch. |
| `assignment_unverified` | Inspect boot-local records and the exact enrolled assignment. Reboot can remove the boot-local copy. |
| `docker_unverified`, `seal_unverified`, `guard_unverified` | Check the reported prerequisite before any administrative reconciliation. A changed Docker configuration can invalidate the v1 seal. |
| `quiescence_unproven` | The stopped Docker subject, enrollment, seal and empty guard match. The engine may still have queued work. Keep starts inhibited. |

The command checks existing files under nonblocking locks. It never acquires the attempt lock used to prove supervisor liveness. It creates no records, consumes no tickets, changes no pins and issues no lifecycle command. It stops at the first missing prerequisite. It cannot detect every concurrent change.

Status can still observe a nonce-only marker and any outstanding phase file. A legacy marker cannot validate a lease. Neither a changed boot ID nor a stopped observation rules out queued work on the current boot.

### Recover Only the Empty Docker Guard

In a disposable guest, a trusted administrator can use `palladium-rootful docker-recover-guard <boot-id> <full-id>` to install a fresh empty guard after a real reboot. The attempt remains unresolved. Keep all starts inhibited. Never change an attempt to qualify for recovery.

1. Independently confirm the reboot and the exact stopped subject. Require the original versioned attempt, seal and enrollment in the protected restore directory. A missing, malformed, nonce-only or current-boot attempt blocks this command. A changed Docker configuration or bridge can also invalidate the original seal.
2. Prepare bpffs, the guard object and the dedicated empty systemd slice as in the [empty guard experiment](#experimental-empty-guard-restore). Refuse existing pins, an existing attachment, an occupied slice, pending files or outstanding launch records. Ordinary `stage-restore` stays blocked. As root, manually stage the exact approved assignment bytes as `/run/palladium-rootful/<full-id>.json` with mode `0600` under the protected `0700` directory. Refuse an occupied path.
3. Supply the current boot ID from `/proc/sys/kernel/random/boot_id` and the full Docker ID. The command locks the existing restore lock and the staged file. It checks the original attempt, assignment and seal and takes fresh stopped inventory and Docker observations before and after installation. It verifies the empty attachment and policy before printing `guard_installed`. On failure, leave any pins in place for reconciliation.
4. Verify the empty guard independently. Require an unchanged attempt file, a stopped subject, no armed permit, create record or start receipt, and refusal of ordinary launch and restore commands. Repeating the guard installation must fail.

The command never releases an attempt, issues a permit or sends a Docker start or restart request. The adapter receives no Docker API request identifier in its OCI callbacks. A previously accepted request could reach the runtime during a later permit window. Before a separate explicit start could be safe, a lifecycle supervisor would need to control all launch paths, prove earlier requests cannot execute, verify the approved binding and empty guard again, and durably record reconciliation. A socket inode or a stopped snapshot cannot supply that proof.

The [disposable Docker recovery fixture](../scripts/research/container-firewall/README.md#recover-an-empty-docker-guard-after-reboot) preserves a new failed attempt across reboot. It exercises legacy guard-only recovery separately with a controlled historical-format record from before a Docker request. A new-format failed attempt stays inhibited.

## Compare a Stopped Podman Store

This read-only experiment compares a stopped rootful Podman subject against an independently approved observation. It requires a trusted local administrator who owns all starts and controls the API service, its mount namespace, the storage and the inventory. Keep starts inhibited. The service and adapter must see the same local overlay graph root at `/var/lib/containers/storage`. A copy or rollback of the store can preserve its anchor. A match cannot establish store continuity or authorize guard restoration, ticket issuance or startup. The commands never write a baseline or change a workload.

In a disposable guest, prepare an exact stopped [rootful Podman binding](container-inventory.md#require-a-specific-rootful-engine) on a dedicated Netavark bridge, with the same restrictions as the launch fixture. Use the matching inventory binary at `/usr/bin/palladium-inventory`. Provision the following as root.

1. In the graph root, create a private `.palladium` directory with mode `0700` on the same filesystem. Create `store-id` there once with mode `0600` and 32 random binary bytes. Keep it with that store. Never regenerate it to resolve a mismatch.
2. In the protected restore directory described above, provision an empty `<id>.lock` file and an independently approved `<id>.assignment`, both mode `0600`. Use the Docker example's assignment format with `engine` set to `podman` and the Podman instance, target, full container and image IDs, network, parent nonce, generation and policy. Keep the original bytes. An instance-bound Podman assignment cannot use `arm`.
3. Run `palladium-rootful podman-snapshot <id>`. Review the selected subject and local store separately. On approval, store the exact output, including its final newline, as a new root-owned `<id>.podman` file with mode `0600` in the protected restore directory. Keep this baseline outside the Podman store. Never overwrite an existing approval.
4. Run `palladium-rootful podman-preflight <id>`. It prints `observations_match` only for an exact match. An unavailable or changed prerequisite fails the comparison. Neither command needs a boot-local assignment, a live slice or pins.

Both commands lock the existing per-ID lock. They take two fresh stopped inventory and runtime observations through the configured rootful service and recheck the files. The versioned snapshot contains only SHA-256 digests of the assignment bytes, the store anchor and the selected metadata. The metadata includes the engine version, cgroup and storage settings, OCI runtime, network backend, container configuration, creation time, network endpoint and bridge configuration. It excludes live peers and engine counters. The socket inode pins one observation and carries no authority across invocations.

For a native test, use the [isolated Podman metadata fixture](../scripts/research/container-firewall/README.md#stopped-rootful-podman-metadata-across-restart-and-reboot). Capture the approved snapshot after preparation. Require a matching preflight before and after the API restart, independently verifying a changed systemd invocation in the same boot. After a real reboot, check that the kernel boot ID changed. Run the comparison once the local Podman API and the exact stopped inventory binding respond, before the fixture replaces the container. A check during early boot can refuse the subject. Keep starts inhibited and inspect the service and binding before running a fresh comparison. Require rejection after replacement and with a missing or changed anchor, altered assignment, changed bridge or unavailable inventory. Check that the baseline remains unchanged and that no launch permits or pins appear.

## Install a Fresh Empty Podman Guard

Use `podman-install-guard <boot-id> <full-id>` only in a disposable guest with the [approved Podman baseline](#compare-a-stopped-podman-store) above. This is a new administrator decision for this boot. Verify the local store and stopped deployment independently, including after any reboot. Keep starts inhibited and retain exclusive control of the engine, deployment, dedicated slice and configuration. Do not automate this command. A copied baseline and store can pass the observation checks.

Create the empty dedicated slice for the approved parent nonce and prepare bpffs and the guard object as in the [guard fixture](container-guard.md#reproduce-the-isolated-test). As root, stage an exact copy of the approved `<id>.assignment` at `/run/palladium-rootful/<id>.json` with mode `0600` in the protected `0700` directory. Refuse an occupied path. After review, supply the current kernel boot ID from `/proc/sys/kernel/random/boot_id` and the full subject ID.

The command locks the restore operation and staged file. It requires the exact approval, anchor, assignment and stopped observations, with no pending staging file, unresolved attempt or launch records. It installs only on an empty, unclaimed parent with no existing pins. It rechecks the stopped subject, empty guard, policy and original records before returning success. Changes or installation failure leave any pins in place for reconciliation. The workload stays stopped and no ticket is issued.

Verify the expected attachment independently. Require refusal with a stale boot ID, changed staging bytes, an outstanding ticket, an occupied slice, an existing attachment or a repeated installation. Plain `install`, `arm` and OCI create and start cannot use a Podman enrollment, even if a replacement transient assignment omits its instance. Automatic restoration and ongoing loss detection remain outside this experiment.

## Supervise a First Podman Start

Use the [disposable QEMU fixture](../scripts/research/container-firewall/README.md#verify-one-supervised-podman-start) to exercise this opt-in, one-shot experiment. The runtime checks the parent guard and effective egress on the paused init. The fixture independently checks effective egress on the running child. Use a new, never-started, long-running subject with `--cgroups=no-conmon`, the [fresh empty guard](#install-a-fresh-empty-podman-guard) above and a separate explicit decision to start it once. Keep all other starts, engine changes and upgrades inhibited. A trusted root operator must control systemd, the binaries, engine, API clients, storage, inventory and policy. A copied or rolled-back host store can preserve approved records. This experiment provides no recovery from rollback, concurrent administrators or loss of the guard.

Use a dedicated root system service named `palladium-podman-<full-id>.service` in `system.slice`. Set `Type=exec`, `Delegate=no`, `Restart=no` and `RemainAfterExit=yes`. Its sole command must run `/usr/lib/palladium/palladium-rootful podman-supervised-start <boot-id> <full-id>` directly. Use the current kernel boot ID and the exact enrolled subject. Do not configure other commands, delegation, activation or retries. The supervisor must initially be the only member of that service cgroup.

This draft requires both engine views to report exactly Podman 5.4.2. For a subject without an entrypoint override, local inspection reports an explicit `Config.Entrypoint` of `null`. The [remote client's decoder](https://github.com/podman-container-tools/podman/blob/v5.4.2/libpod/define/container_inspect.go#L110-L152) converts that value to an empty list, which remote inspection prints as `[]`. Require exactly that pair. The supervisor projects only the local value to `[]` for the full fingerprint comparison. The approved remote snapshot stays unchanged. Missing fields, nonempty entrypoints and other representations fail the check.

The supervisor compares local and socket observations with the approved baseline twice and checks the exact stopped inventory binding, staging, anchor and empty guard. Before dispatch it locks and syncs a new `<id>.attempt` in the protected restore directory. It starts one local Podman child. The visible runtime flag correlates callbacks. Each also requires the live, locked attempt, matching boot and approval, service invocation, cgroup inode, host identities and live process handles. The immediate caller must be the installed conmon for create and the supervisor's Podman child for start. The adapter checks the same conmon across both phases. Each phase claims its slot once in the protected boot directory before invoking crun. Labelled forced deletion by that child closes admission and cannot issue a receipt.

Require both phase receipts, successful supervisor exit and the supervisor's new `<id>.podman-result` in the protected restore directory. After the Podman CLI exits successfully, the supervisor checks that only it and the recorded conmon remain in the service. It holds pidfds for conmon and init and checks both local and socket views, the image, assigned network, process and cgroup identities, network namespace, OCI bundle and init privileges. Both running observations require the sole effective egress program on the init's exact scope to match the program ID sampled before the durable attempt and again at dispatch. These samples establish agreement at the inspected times. Each observation also requires a matching running inventory binding for the configured instance, target, pinned socket, container ID, PID, image and original start timestamp. Before publishing the result it rechecks the phase records, current approval, boot and live lease. This records a point-in-time observation. Check the guard independently. Service startup alone proves none of this. `RemainAfterExit=yes` keeps the service available for detached conmon. Waiting for the unit to become inactive can therefore hang. Inspect the main process exit status and result with a bounded deadline.

Require refusal for a stale boot, wrong unit, delegated or occupied cgroup, changed approval, previously started subject, copied flag from another service, repeated phase or lost controller. Verify that an unrelated callback leaves the legitimate phase records unchanged. Interrupt fresh fixtures before and after each runtime phase. Keep any published attempt, guard and receipts even on success. A timeout, missing result or failure can leave a running workload. Inhibit starts and reconcile the subject and guard independently. Neither exit status nor any record permits a retry, reset or retirement. The Docker status command does not interpret Podman attempts.

### Keep the original init under observation

For a separate experiment with a new enrolled subject, set the sole service command to `/usr/lib/palladium/palladium-rootful podman-managed-start <boot-id> <full-id>`. Use the same unit settings and first-start requirements. This command is opt-in. Check the protected result and the original live service main process for startup evidence. The command releases the transaction locks after publishing the result and keeps the service cgroup and original init and conmon handles open until the wait ends. `podman-observe-init` still requires a completed service invocation.

A successful managed exit reports that the original init exited. With `RemainAfterExit=yes` the unit can remain active after its main process exits and conmon can survive. When both handles are ready together, the exit order is unknown. A conmon exit observed alone makes the lifetime unverified. Keep starts inhibited and preserve the guard and records. Exit cause, resource cleanup, service death and guard loss require independent reconciliation by the trusted operator.

### Observe init exit after owner loss

In a new disposable rootful Podman experiment, use the same dedicated service name with `Type=exec`, `ExitType=main`, `Delegate=no`, `Restart=no`, `RemainAfterExit=no`, `KillMode=control-group` and `TimeoutStopSec=30s`. Keep the default `KillSignal=SIGTERM`, `FinalKillSignal=SIGKILL`, `SendSIGKILL=yes` and `SendSIGHUP=no`. Leave `SuccessExitStatus` and `RestartForceExitStatus` empty. Set the sole `ExecStart` to `/usr/lib/palladium/palladium-rootful podman-managed-start-with-stop <boot-id> <full-id>` and the sole `ExecStopPost` to `/usr/lib/palladium/palladium-rootful podman-managed-stop-post <boot-id> <full-id>`. Pass both commands directly and leave the other service commands unset. This profile requires typed systemd property queries through the host's trusted `busctl`.

This profile writes a current-boot v3 attempt before OCI start and records the original private PID namespace. After systemd reports that the original owner died by `SIGKILL`, the authenticated post-stop process can signal the original live init through its verified pidfd. The decision requires the complete protected launch records, original Podman socket identity and guard, and exact current process, namespace and cgroup observations. The command reports a verified init exit after the pidfd becomes ready. An absent, changed or uncertain input leaves the outcome unverified. Normal successful main-process exit causes no signal from this hook.

Read the post-stop outcome in the original service journal.

- `The original Podman init exit was observed after owner loss.` confirms exit through the held pidfd after the stop.
- `The original Podman workload was already stopped. Starts remain inhibited.` means the original PID was absent and both Podman views agreed on the original start and finish before and after checking the stopped binding and controller. The handler sent no signal.
- `Podman owner-loss stop unverified` means the evidence was incomplete or changed. Treat the workload's state as unresolved.

Keep starts inhibited and preserve the original records and pins for all outcomes. The post-stop observation covers the original workload's exit. Cleanup, a new start, an incomplete launch and containment after loss of the guard require independent reconciliation. The v2 entry points continue to use their existing profiles.

An offline Debian 13 trial on `9f6f368` verified the owner-loss post-stop
path. It observed exit of the original private init and preserved the guard
and sibling. The guest used current locally built rootful, inventory and
guard artifacts alongside a previously verified helper package.

### Observe a running Podman init

After the supervised service exits successfully, run `palladium-rootful podman-observe-init <full-id>` as root. This experimental snapshot covers the enrolled init from a completed **current-boot v2** attempt. It reads the existing records under nonblocking locks and uses local Podman and its API. Socket activation may start the API service. It never acquires the marker lease, publishes a receipt, changes guards or requests a workload transition.

Exit zero and `init_guard_observed` mean the supervisor result, phase records and current approval matched. The adapter checks the successful service invocation, surviving conmon, live init, image, assigned network name, OCI bundle, privilege fields, process and cgroup identities and network namespace. Two samples must also resolve the exact configured inventory target and full container ID through the pinned rootful Podman socket. Both samples compare the PID, start time and image with the matching local and remote Podman observations. The adapter checks the parent's direct program and frozen policy and compares the effective egress program on the init's actual child cgroup with that pin. Both samples must match the original start timestamp and admitted guard recorded in the supervisor result. Results written before this evidence was recorded report `records_unverified`.

The command samples host uptime before opening the records and after the final checks. A positive result requires both samples to fall within one 15-second freshness window. An expired window or invalid clock check reports `init_unverified`.

A nonzero exit means protection was unverified. A busy restore lock reports `busy`. Record or approval failures report `records_unverified`, service, process or live binding mismatches report `init_unverified`, and guard inspection failures report `guard_unverified`. Keep starts inhibited and have the trusted operator reconcile the workload. Preserve records and pins.

The observation samples current state. It cannot prove uninterrupted protection, packet delivery or the status of other processes or existing sockets. It grants no lifecycle authority and does not change public inventory status.

## Recover an Empty Podman Guard After Reboot

Use `palladium-rootful podman-recover-guard <current-boot-id> <full-id>`
in an isolated guest. Recovery installs the empty guard and preserves the
launch record. Starting the workload requires separate authority.

For an unresolved launch, recovery accepts an interrupted version 2 attempt or an interrupted first
launch written by packaged image enrollment in version 4. The persistent
approval digest covers the enrollment, approved Podman snapshot, storage
anchor and inventory configuration. A separate live digest binds file
identities, staging, trusted executables, the current cgroup and API socket.
Current-boot launch checks require both digests.
The protected host store and administrator establish provenance.

For version 4, keep the original acquisition receipt on the same device
and inode. Recovery compares the receipt, the repository and the local and
socket image evidence, along with the confirmed firewall policy. A copied
receipt or a changed policy requires a separate operator review.

Keep one reviewed binary set throughout each trial. Stop and reconcile old controllers before an upgrade. Version 1 lacks a separately verifiable persistent digest. The adapter leaves earlier, malformed, incomplete and unknown versions blocked. Never convert or rewrite a marker to qualify it for recovery.

1. For an interrupted launch, inhibit other lifecycle operations and independently verify a real reboot, unchanged deployment, exact stopped subject and absence of a completed or pending supervisor result. Require the original canonical v2 or v4 attempt from a different boot. Even an expired current-boot attempt blocks recovery.
2. Recreate the approved empty slice and prepare bpffs and the local Podman socket. Create a fresh root-only staging directory and exclusively stage the original assignment bytes with mode `0600` as in the [fresh guard installation](#install-a-fresh-empty-podman-guard). Do not restore boot-local phase records. Supply the **current** kernel boot ID and full Podman ID.
3. The adapter locks the existing restore lock followed by the staged assignment. It reads the original marker without taking its lease lock. It requires fresh local and socket observations under the same [never-started profile](#supervise-a-first-podman-start), including the exact approved snapshot, stopped inventory binding, `created` state and zero start time. It compares the persistent digest and checks the new boot's live identities for drift across installation. Historical process and socket identities grant no authority.
4. Require `guard_installed`, an unchanged attempt, an empty parent with the expected egress policy and a stopped subject. Repeated installation must fail. On any failure keep starts inhibited and retain the marker and any pins, including partially installed guards.

Use the [two-boot test specification](../scripts/research/container-firewall/README.md#check-podman-guard-only-recovery-across-two-boots) to test this path separately from a successful launch.

The `9f6f368` native trial interrupted a registered v2 attempt before the
workload started. Same-boot recovery refused. After an actual reboot,
guard-only recovery installed the expected guard on the empty parent and
preserved the original unresolved attempt. The workload stayed stopped,
with no launch result or new start authority.

### Seal a Reconciled Stop Before Reboot

For a completed version 4 first launch or version 5 restart with a redundant
guard, reconcile the original stopped workload on the launch boot. Use the
predecessor reference from reconciliation with
`palladium-rootful podman-seal-stopped <boot-id> <predecessor> <full-id>`.
The command checks the confirmed rule, original acquisition, exact stop and
empty guard. It writes a root-only stop receipt tied to the attempt, result
and Podman metadata. Repeating the command verifies the existing receipt.
Seal the stop before issuing any successor approval for that attempt.

After reboot, prepare the current boot's staging and empty slice as above.
Preserve the attempt, result and stop receipt. Recovery compares the local
and socket observations with the sealed finish time and stopped metadata
before and after guard installation. Check that the original workload
is still stopped and the original records remain intact.

## Reproduce in a disposable guest

Build on a compatible Linux system with `cargo build --locked -p palladium-rootful`. Copy the binary and `scripts/tests/rootful-guard.py` into the [guard test guest](container-guard.md#reproduce-the-isolated-test). Keep the receiver, counters, root-only pin directory and local image stores from that setup. Use the same repository-relative script locations.

Install the test binary and enable the local Podman socket only in this isolated guest.

```sh
sudo install -m755 palladium-rootful /usr/lib/palladium/palladium-rootful
sudo mkdir -m700 /run/palladium-rootful
sudo systemctl start podman.socket
python3 scripts/tests/rootful-guard.py podman
```

For the Docker phase, register this additional runtime under `runtimes` in the guest's Docker daemon configuration. Preserve every existing setting and restart that guest daemon. Use the Docker bridge configuration from the guard fixture.

```json
{
  "runtimes": {
    "palladium": {
      "path": "/usr/lib/palladium/palladium-rootful"
    }
  }
}
```

Run `python3 scripts/tests/rootful-guard.py docker`. Discard the isolated guest after testing.

## Observations

In the Debian 13 guest, Docker 26 with runc 1.1.15 and Podman 5.4 with crun 1.21 issued separate create and start calls. Podman's default conmon placement occupied the parent before create, so the guard refused it. The verified path used `--cgroups=no-conmon`.

Both engines passed a first start and a second approved start for each of two same-image siblings in the interlock isolation fixture. The fixture supplied separate approved assignments with opposite address rules. With repository policy enabled, the canonical repository supplies one shared rule for its workloads. Every fixture run had both allows and drops at cgroup egress on IPv4 and IPv6 with TCP and UDP. The external receiver observed the allowed SYNs and datagrams and zero denied arrivals. All four additional unarmed starts returned an approval error with unchanged hook and receiver counters. Separate manual trials set the deadline to zero or changed the approved generation after arming. Both engines refused each of these starts without increasing the hook counters.

The [additional bridge and publication tests](rootful-flows.md) cover host and peer traffic through the same interlock. They measure published replies separately with the guard test driver. The interlock continues to refuse published ports.
