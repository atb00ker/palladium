# Linux container inventory

[Palladium's inventory diagnostic](../apps/inventory/src/main.rs) reads Docker and Podman on the current machine. It lists running and stopped workloads, tracks replacements and reports which ones match a local administrator's binding. It never writes to the runtime, applies rules or reports active protection. It works independently of the firewall daemon and web access.

The native desktop and helper packages install the diagnostic and a root-only
local inventory socket. Palladium starts the socket when the firewall service
starts. It opens no TCP port. The inventory worker reads the selected runtime
sockets inside a separate systemd sandbox. The firewall service continues to
hide home directories and `/run/user` from its own processes. The worker has
read-only access to `/run/user` for explicitly configured rootless sockets and
cannot reach the owners' home directories.

To build the diagnostic independently, run
`cargo build --locked -p palladium-inventory`.

## Choose local endpoints

Create `/etc/palladium/firewall-inventory.json` as a regular file owned by root, mode `0600`, under a root-controlled directory. Use an atomic replacement when updating the file. No endpoint is discovered automatically. The configuration accepts up to 16 distinct instances and 512 bindings per instance within 256 KiB. An empty `instances` array opts out.

Use a unique, permanent instance ID for each engine installation. Keep it unchanged through routine restarts. Assign a new ID when changing the engine installation or reassigning a UID. A rootful socket must be under `/run` outside `/run/user`. A rootless socket must be under the specified owner's `/run/user/<uid>`. The example assumes one instance of each kind.

```json
{
  "version": 1,
  "instances": [
    {"id":"docker-main","runtime":"docker","owner_uid":0,"socket":"/run/docker.sock"},
    {"id":"podman-main","runtime":"podman","owner_uid":0,"socket":"/run/podman/podman.sock"},
    {"id":"docker-dev","runtime":"docker","owner_uid":1001,"socket":"/run/user/1001/docker.sock"},
    {"id":"podman-dev","runtime":"podman","owner_uid":1001,"socket":"/run/user/1001/podman/podman.sock"}
  ]
}
```

Only configure trusted engines and runtime owners. Use the actual socket path without symlinks. The Linux client needs `openat2` and `/proc/self/fd`. It pins the socket and verifies both filesystem owner and connected peer UID before sending any HTTP request. Rootless owners can control what their own runtime reports. A successful UID check does not authenticate container labels or prove process placement.

The client uses local Unix sockets exclusively. It accepts no endpoint from a client, environment variable or engine response. Its requests are limited to GET for the version, container list including stopped containers, inspection by validated full ID and events. It expects Docker API 1.44 or Podman's Docker-compatible API 1.41. An unavailable or incompatible runtime is offline. Keep runtime sockets private. A supervised reader must have access to each selected socket. Never grant a UI or a read-only administrator access to the underlying engine socket.

## Bind a deployment

To bind a standalone workload, obtain its full 64-character ID from the trusted deployment process or the administrator's local runtime CLI. Add a `bindings` array to its instance. Each entry has a deployment ID and the exact current container ID. For Compose add the project, service and replica slot. Example IDs below are placeholders.

```json
[
  {
    "deployment": "nightly-import",
    "container_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  {
    "deployment": "billing-worker-2",
    "container_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "compose": {"project":"billing","service":"worker","replica":2}
  }
]
```

Use a permanent deployment ID per independently managed slot. Do not recycle it for a different workload. Keep deployment and instance IDs to 1–128 ASCII letters, digits, hyphens, underscores or periods. A Compose binding requires an exact match for the three slot labels and `com.docker.compose.oneoff=false`. Duplicate slots, mismatched labels and replacements awaiting a new pin require repair. Stop and remove obsolete duplicates, then have the trusted administrator or deployer approve the replacement's exact ID by updating the file. No combination of name, image, address or labels grants a replacement the old binding.

The opaque target ID includes runtime, instance ID, owner, socket path, deployment and any declared Compose slot. A verified replacement keeps the same target. Unbound containers use a separate ID space. Live incarnations are scoped to one watcher session and engine instance. An incarnation changes on replacement, process restart, socket replacement, a detected runtime outage or changes to the observed image, network endpoints or namespace metadata. Editing unrelated bindings preserves the current incarnation and cannot restore a pre-outage incarnation. Removing and restoring an engine instance starts a fresh incarnation. A rename updates the display name. Stopped, missing and unavailable targets have no live incarnation.

## Inspect and watch

Run the trusted build as root. The first command prints a JSON snapshot. The second prints a complete snapshot when the observed inventory changes.

```sh
sudo ./target/debug/palladium-inventory
sudo ./target/debug/palladium-inventory --watch
```

The report contains an opaque revision, endpoint availability by configured instance ID and workload rows. A running bound workload reports `unsupported` with `first_packet_unverified`. An unbound observation reports `unbound`. An offline binding can report `runtime_offline`, `missing_container`, `container_stopped` or `repair_binding`. Check the endpoint map even when the command succeeds. A cold socket-activated service may appear offline until a subsequent sample. A missing, unsafe or invalid configuration stops the command. Discard previous results when the watcher exits.

An explicit stopped inspection with PID zero is required for `container_stopped`.
A bound workload in a temporary state such as paused or restarting reports
`offline` with `repair_binding` and no incarnation, even when its runtime endpoint
is online. Reinspect after the workload state settles before acting on the binding.

The watcher checks the configuration and polls for event hints three seconds after each cycle. Events only request a fresh snapshot. A delayed or replayed event cannot install, move or remove a binding. The watcher takes a full snapshot on startup, after instance configuration changes and on the next poll after a failed snapshot. To recover missed hints it also takes a snapshot on the first poll at least 30 seconds after the last snapshot began. Slow reads can extend the interval. Each instance has a 12-second snapshot deadline, with six seconds per request. A failed, oversized, malformed or partial snapshot marks that instance offline and removes live references. The client limits a list to 4 MiB and 512 containers, an inspection to 512 KiB, version metadata to 64 KiB and event reads to 128 KiB. Unrelated instances reconcile independently.

Runtime responses can include private data. The diagnostic omits socket paths, full runtime IDs, credentials, command lines, environment, addresses, raw labels and mounts from output. Keep snapshots local. A future supervised consumer must recheck the trusted configuration, live endpoint, binding and incarnation at admission, then verify the external guard and placement before startup under [ADR 002](adr/002-container-enforcement.md). A cached observation cannot authorize a launch.

## Inspect an image repository

Check repository evidence for one container on a configured instance as a
local administrator.

```sh
sudo palladium-inventory --image-repository "$PALLADIUM_INSTANCE" "$CONTAINER_ID"
```

The command prints the canonical repository when the stored launch reference
matches a repository digest on the container's exact image. For example,
Docker's `atb00ker/palladium:v1` and Podman's
`docker.io/atb00ker/palladium:v2` can both resolve to
`docker.io/atb00ker/palladium`. A Podman reference must already identify a
registry. The command uses the configured local runtime socket and looks up
the image by immutable ID. All requests are local and read-only.

A nonzero result means the local evidence was unavailable, changed, or did
not establish a repository. A local tag alone cannot establish a match. A
successful result supplies repository evidence for [image policy
selection](adr/002-container-enforcement.md#image-repository-policy).
The command is read-only and grants no approval to start a workload.

To require evidence for a particular stopped binding, also pass the opaque
target ID from Workloads.

```sh
sudo palladium-inventory --image-repository "$PALLADIUM_INSTANCE" "$CONTAINER_ID" "$TARGET_ID"
```

The command checks the same stopped workload and endpoint before, during and
after inspecting its image. A changed start, network, image or binding leaves
the repository unverified. The output remains a repository name only.

## Verify a stopped binding locally

A local administrator can check an exact configured binding before preparing
a host-managed guard. Pass the configured instance ID, the opaque target ID
from the inventory report, and the full runtime ID from the trusted deployment.

```sh
sudo palladium-inventory --verify-stopped-binding "$PALLADIUM_INSTANCE" "$PALLADIUM_TARGET" "$CONTAINER_ID"
```

The command takes a fresh snapshot through the configured engine socket and
checks the binding again against the current configuration. It returns success
without writing any runtime data to stdout. The selected workload must have
a stopped lifecycle state and no process. A changed ID or an ambiguous Compose
slot requires explicit reconciliation. The launcher still needs to verify
placement, the guard and its own admission immediately before startup.

### Require a specific rootful engine

For a deployment that requires rootful Podman, name the expected engine
explicitly. Substitute `docker` for a rootful Docker deployment.

```sh
sudo palladium-inventory --verify-rootful-stopped-binding podman "$PALLADIUM_INSTANCE" "$PALLADIUM_TARGET" "$CONTAINER_ID"
```

This applies the same stopped binding checks and additionally requires the
named runtime, UID 0 for the configured owner, socket and peer, and the exact
socket path `/run/podman/podman.sock` or `/run/docker.sock` for that runtime.
It rejects world-writable sockets and requires exactly one matching engine
among the Docker and Podman engine components in the version response.
The generic check above continues to accept configured rootless instances
and custom socket paths.

A zero exit status confirms only this observation. A nonzero status means
the check failed. The command writes no enrollment or recovery records.
It cannot prove that the engine or its storage survived a restart unchanged.
A socket can outlive an API service process, and its inode can change after
a reboot. This check grants no authority to restore a guard or start a workload.

### Require a Specific Rootless Owner and Engine

The [rootless recovery preflight](container-rootless.md#restart-one-owner-broker)
uses the owner-scoped check. A local administrator can also run it directly.

```sh
sudo palladium-inventory --verify-rootless-stopped-binding docker "$OWNER_UID" "$INSTANCE" "$PALLADIUM_TARGET" "$CONTAINER_ID"
```

The selected instance must match the specified non-root owner and engine.
The check pins the socket at `/run/user/<uid>/docker.sock` for Docker or
`/run/user/<uid>/podman/podman.sock` for Podman. It verifies the socket and
connected peer UID, rejects world-writable sockets, and requires exactly one
matching engine among the Docker and Podman engine components. Like the
other stopped checks, success confirms a fresh observation of that exact
binding. Start approval is a separate operation.

## Verification

Run `cargo test --locked -p palladium-inventory` for the Unix socket fixtures and reconciliation tests. A disposable Debian 13 guest with Docker 26.1.5 and Podman 5.4.2 exercised the four local endpoints. The same image and name appeared under four separate targets. The watcher observed rootless Docker start and stop, and loss and restoration of the rootful Podman socket. Running as a non-root account was refused.

To check the installed service boundary in a disposable systemd guest, start
rootless Docker and Podman under one test account. Create one running
container with the same name in each engine and configure both exact IDs as
bindings. Start `palladium-firewalld.service`, then run this check with the
test account and workload name.

```sh
sudo python3 scripts/tests/inventory-socket.py verifier pd142-inventory
```

The check exercises the actual read-only worker, root-only feed, runtime
separation, socket shutdown and reconnect. It confirms the daemon does not
see the user runtime socket from its own mount namespace, and its firewall
state stays stable when the feed is stopped. A restored feed issues fresh
live incarnations.
