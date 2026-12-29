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

The launch mutex is the assignment file lock. The supervisor must not replace it concurrently. Treat missing records, an engine change, lost containment or a reboot as a reason to block launches and re-establish approved state. The adapter cannot stop a running workload by itself on loss of containment. Active policy replacement, service recovery, published replies, additional network topologies, boot and full engine lifecycle coverage remain open.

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
