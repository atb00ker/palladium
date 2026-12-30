# Rootful OCI launch interlock

`apps/rootful` is a Linux adapter for the [preinstalled cgroup guard](container-guard.md). It exercises a narrow path through Docker and Podman in an isolated guest. It is outside the desktop and firewall packages. Keep restrictive container policy unavailable in the public API pending the remaining [#138](https://github.com/atb00ker/palladium/issues/138) lifecycle work.

## Trust and scope

The host administrator controls the system manager, initial namespaces, runtime binaries and sockets, network, storage directories and assignment. Anyone able to change the engines or access their privileged sockets is part of that trust boundary. The supervisor must own all lifecycle operations and preserve a dedicated parent. The adapter does not protect against a hostile administrator.

The test uses one approved bridge, an overlay image, no additional mounts or devices, a private IPC namespace, no capabilities, no new privileges and no automatic restart. Health checks, interactive sessions, published ports, shared namespaces, extra socket descriptors, exec, restore and combined OCI run are outside the profile. A Docker network setup hook must match the running system dockerd and the expected container. Podman uses a private network namespace and keeps conmon outside the guarded parent.

Only select this runtime explicitly on disposable managed containers. Keep the system's normal runtime as the default. The fixture uses no in-container helper. It exercises no existing deployments, published services or application firewall settings.

## One explicit start

1. A trusted host supervisor creates an empty slice and a stopped container, then approves its full ID, image digest, engine, verified target, network, fresh parent nonce, policy generation and address rule. The fixture uses synthetic targets. It writes the [assignment](../scripts/tests/rootful-guard.py) to `/run/palladium-rootful/<id>.json` as root with mode `0600` under a root-only `0700` directory. This is transient test state. A production supervisor still needs independent confirmed storage and verified inventory binding.
2. The supervisor calls `palladium-rootful install <id>` once. The adapter checks the stopped container using a fixed client and a pinned root-owned local Unix socket with a root peer. It verifies the configured engine, runtime, placement, network and isolation options before installing a dedicated guard.
3. For each start, the supervisor calls `palladium-rootful arm <id>`. The adapter inspects the stopped container again and requires an empty, guarded parent. One approval lasts at most 120 seconds of boot time. The supervisor can use `cancel <id>` while the parent remains empty.
4. The engine invokes the adapter as its OCI runtime. The adapter consumes the approval, checks the exact create arguments, bundle, hooks, mount sources, process restrictions, guard, engine socket and assignment, then delegates only OCI create. A failed operation consumes its approval.
5. The initial process is now present and paused. The adapter verifies its runtime state, private network, cgroup, capability masks, lack of socket descriptors and no-new-privileges bit. It records the bundle digest, PID and proc and cgroup inodes. Podman's network namespace must match the selected namespace file.
6. On the separate OCI start, the adapter consumes this second record. It verifies the same bundle, initial process, placement, guard, assignment, deadline and engine socket before delegating start. An extra start requires fresh approval. Pins remain across wrapper exit.
7. For removal, the supervisor must inhibit starts, drain the workload and sockets and remove the container. Run `palladium-rootful retire <id>` before stopping the empty slice and removing its assignment. A failed or interrupted launch needs reconciliation by the trusted supervisor. Never remove a live guard to make a retry pass.

The launch mutex is the assignment file lock. The supervisor must serialize assignment changes and lifecycle operations with that lock. Treat missing records, an engine change, lost containment or a reboot as a reason to block launches and re-establish approved state. The adapter cannot stop a running workload by itself on loss of containment. Active policy replacement, service recovery, published replies, additional network topologies and full engine lifecycle coverage remain open.

## Experimental empty guard restore

This opt-in Docker experiment stages an explicitly enrolled assignment and restores an empty guard for one exact stopped container on a dedicated local bridge. The host supervisor supplies the independently approved assignment, fixed runtime registration, existing full container ID and the same dedicated empty systemd slice. Configured inventory has no trusted stopped target-to-full-ID binding exposed to this adapter. The supervisor must establish that binding before approval. All commands leave the container stopped and issue zero launch permits. This experiment provides no automatic boot ordering and has no API or policy integration.

Provision `/etc/palladium/rootful-restore` and `/run/palladium-rootful` as root with mode `0700`. The persistent files are root-owned with mode `0600`. The restore commands serialize per container ID on a separate persistent `<full-id>.lock` file. Keep that lock in place while any restore operation may run. Boot-local launch operations continue to lock the transient assignment inode.

- `seal-restore <full-id>` checks the stopped container, verifies the existing empty guard and writes an exclusive, durable intent to `/etc/palladium/rootful-restore/<full-id>.json`. The record stores the complete binding, image ID, exact assignment digest and a digest of inspected metadata. The metadata includes the Docker engine ID, server version, cgroup and storage settings, custom runtime registration, container name and creation time, container and host configuration, and the bridge ID and settings. The fingerprint excludes live peer lists and engine counters. The file contains no container environment or command values.
- `enroll-restore <full-id>` checks the existing v1 seal against the exact locked assignment and current stopped Docker metadata, then publishes the raw assignment bytes to `/etc/palladium/rootful-restore/<full-id>.assignment`. It refuses to overwrite an existing enrollment.
- `stage-restore <full-id>` requires the persistent assignment and a current v1 seal. With Docker available, it revalidates the stopped container and publishes the exact assignment bytes to `/run/palladium-rootful/<full-id>.json`. An idle existing assignment with identical bytes can be reused. A divergent file, a launch record or an interrupted staging file blocks staging.
- `restore-guard <full-id>` requires the durable seal and an exact match to the current assignment and stopped metadata. It calls the same kernel installer used by `install`, which refuses any preexisting pin directory, occupied parent or existing attachment. The adapter then verifies the empty attachment and rechecks the intent, assignment and stopped metadata before returning success.

The seal, enrollment and staged assignment are published exclusively after syncing the file, then the containing directory is synced. Interrupted publication can leave a root-only `.pending` file. If a command fails or the enrollment becomes stale, inhibit starts before reconciling persistent records, the boot-local assignment, and the actual pins, cgroup and attachment. The experiment leaves any created pins in place for reconciliation.

Use the following procedure only in a disposable guest with the existing rootful Docker runtime configuration, preloaded guard image with ID `1acc583eae14dc672aeab2274861c1283ed5a631556b4417169588d4328a7f7a`, `pd131` bridge, bpffs mount and installed egress object. Use a root shell in that guest. This fixture uses a synthetic approved target.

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
import sys

container, image, nonce = sys.argv[1:]
print(json.dumps(dict(engine="docker", container_id=container, image_id=image,
    target=dict(kind="container", id="a" * 64), nonce=list(bytes.fromhex(nonce)),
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

Both engines passed a first start and a second approved start for each of two same-image siblings with opposite address rules. Every run had both allows and drops at cgroup egress on IPv4 and IPv6 with TCP and UDP. The external receiver observed the allowed SYNs and datagrams and zero denied arrivals. All four additional unarmed starts returned an approval error with unchanged hook and receiver counters. Separate manual trials set the deadline to zero or changed the approved generation after arming. Both engines refused each of these starts without increasing the hook counters.

The [additional bridge and publication tests](rootful-flows.md) cover host and peer traffic through the same interlock. They measure published replies separately with the guard test driver. The interlock continues to refuse published ports.
