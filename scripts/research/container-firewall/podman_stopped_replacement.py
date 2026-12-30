"""Check a stopped Podman replacement through the installed read-only V2 API."""

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import time
from pathlib import Path

from podman_supervised_start import (
    CONFIG, FIREWALL_SOCKET, IMAGE, REVISIONS, SOCKET, check, daemon_pid, identity, pin_endpoint,
    podman, policy_sample, private, public_read, remaining, require_podman_units, run, save, wait_inventory,
)

LAB = Path("/root/pd138-podman-replacement")
INSTANCE = "proof-stopped-podman"
LABEL = "io.github.atb00ker.palladium.fixture"


def require_guest():
    check(os.getuid() == os.geteuid() == 0, "Use a root shell in the disposable guest")
    check(run("systemd-detect-virt", "--vm", timeout=5) == "qemu", "Expected a disposable QEMU guest")
    private(LAB, directory=True)
    check(not any(LAB.iterdir()), "Expected an empty private opt-in directory")
    require_offline()
    parent = CONFIG.parent.lstat()
    check(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022
          and not os.path.lexists(CONFIG), "Expected a protected configuration directory and no inventory file")


def require_offline():
    check(Path("/proc/self/ns/net").samefile("/proc/1/ns/net"), "Expected the guest system network namespace")
    check(os.listdir("/sys/class/net") == ["lo"], "Expected loopback only")
    for family in ("-4", "-6"):
        check(not run("ip", family, "route", "show", "table", "main", timeout=5),
              "Expected an offline guest with no routes")


def target_id(key):
    data = ["palladium.inventory.v1", "podman", INSTANCE, 0, str(SOCKET), key]
    return hashlib.sha256(json.dumps(data, separators=(",", ":")).encode()).hexdigest()


def offline_row(target, name, reason):
    return {"target": {"kind": "container", "id": target}, "runtime": "podman", "instance": INSTANCE,
            "owner_uid": 0, "display_name": name, "incarnation": None, "coverage": "offline", "reason": reason}


def read_workloads(pid, deadline):
    before = public_read(pid, "capabilities", deadline)
    workloads = public_read(pid, "workloads", deadline)
    after = public_read(pid, "capabilities", deadline)
    stamps = tuple(workloads.get(key) for key in REVISIONS)
    if before["revisions"] != after["revisions"] or not all(stamps) or stamps != tuple(
        after["revisions"].get(key) for key in REVISIONS
    ):
        return None
    check(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:[0-9a-f]{64}", stamps[0]),
          "Invalid installed inventory revision")
    check(before["workload_kinds"] == after["workload_kinds"] == ["application", "container"],
          "Expected container inventory capability")
    rows = [row for row in workloads["workloads"] if row["target"]["kind"] == "container"]
    return stamps, rows


def replacement_sample(sample, baseline, stopped, missing, unbound):
    if sample is None:
        return False
    revisions, rows = sample
    revision = revisions[0]
    check(revision.partition(":")[0] == baseline[0].partition(":")[0] and revisions[1:] == baseline[1:],
          "The installed watcher, rules or status changed")
    if rows == [stopped]:
        check(revision == baseline[0], "A fresh revision retained the original stopped identity")
        return False
    check(revision != baseline[0], "Replacement did not advance the installed inventory revision")
    # Removal can race a refresh between the engine list and exact-ID inspect.
    if rows in ([missing], [{**missing, "reason": "runtime_offline"}]):
        return False
    check(len(rows) == 2 and missing in rows and unbound in rows, "Unexpected replacement Workloads rows")
    return True


def verify_stopped(record, container, name, token):
    state = record["State"]
    check(record["Id"] == container and record["Name"].removeprefix("/") == name
          and record["Image"].removeprefix("sha256:") == IMAGE and record["Config"]["Labels"][LABEL] == token
          and record["HostConfig"]["NetworkMode"] == "none" and state["Status"] == "created"
          and state["Running"] is False and state["Pid"] == 0 and state["StartedAt"] == "0001-01-01T00:00:00Z",
          "Expected the exact never-started fixture container")


def trial(descriptor, endpoint, pid, deadline):
    def timeout():
        return min(10, remaining(deadline))

    def remote(*args):
        return run("/usr/bin/podman", "--remote", "--url", f"unix:///proc/{os.getpid()}/fd/{descriptor}",
                   *args, timeout=timeout())

    def inspect(container):
        row, = json.loads(remote("inspect", "--type=container", container))
        verify_stopped(row, container, name, token)

    def create():
        container = podman("create", "--pull=never", "--network=none", f"--name={name}", f"--label={LABEL}={token}",
                           "--restart=no", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                           IMAGE, "/bin/true", timeout=timeout())
        check(re.fullmatch("[0-9a-f]{64}", container), "Expected a full fixture container ID")
        inspect(container)
        return container

    def check_inputs():
        private(CONFIG)
        check((identity(CONFIG), CONFIG.read_bytes()) == binding and identity(SOCKET) == endpoint
              and identity(FIREWALL_SOCKET) == firewall_socket, "The configured binding or installed socket changed")

    options = ("ps", "--all", "--quiet", "--no-trunc")
    info = json.loads(remote("info", "--format=json"))
    check(info["version"]["Version"] == "5.4.2" and info["store"]["graphRoot"] == "/var/lib/containers/storage"
          and not remote(*options) and not podman(*options, timeout=timeout()),
          "Expected an empty stock rootful Podman 5.4.2 engine")
    token = secrets.token_hex(16)
    name = f"pd138-replacement-{token}"
    deployment = f"{name}-slot"
    firewall_socket = identity(FIREWALL_SOCKET)
    original = create()
    config = {"version": 1, "instances": [{"id": INSTANCE, "owner_uid": 0, "runtime": "podman",
              "socket": str(SOCKET), "bindings": [{"deployment": deployment, "container_id": original}]}]}
    data = json.dumps(config, separators=(",", ":")).encode()
    save(CONFIG, data)
    binding = (identity(CONFIG), data)
    target = target_id(["bound", deployment, None])
    stopped = offline_row(target, name, "container_stopped")

    def baseline_sample():
        sample = read_workloads(pid, deadline)
        return sample[0] if sample is not None and sample[1] == [stopped] else None

    baseline = wait_inventory(baseline_sample, deadline)
    saved = policy_sample(pid, deadline)
    status = saved[1]
    check("reason" not in status and "pending" not in status and status["activity_generation"]
          and status["activity_sequence"].isdigit(), "Expected stable policy and an authorized Activity revision")
    require_offline()
    check_inputs()
    check(remote(*options) == original, "Expected only the verified original ID")
    inspect(original)
    remote("rm", original)
    check(not remote(*options), "Expected the verified original ID to be absent")
    replacement = create()
    check(replacement != original and remote(*options) == replacement, "Expected one distinct replacement ID")
    missing = offline_row(target, deployment, "missing_container")
    unbound = offline_row(target_id(["unbound", replacement]), name, "unbound")
    check(missing["target"] != unbound["target"], "Expected separate bound and unbound target IDs")
    wait_inventory(lambda: replacement_sample(read_workloads(pid, deadline), baseline, stopped, missing, unbound),
                   deadline)
    inspect(replacement)
    check_inputs()
    check(policy_sample(pid, deadline) == saved, "Rules, status, confirmed policy or Activity revision changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.parse_args()
    require_guest()
    require_podman_units()
    pid = daemon_pid()
    os.umask(0o077)
    with pin_endpoint() as (descriptor, endpoint):
        trial(descriptor, endpoint, pid, time.monotonic() + 120)
    print("PASS installed Workloads kept the old target offline and reported a distinct offline unbound replacement")


if __name__ == "__main__":
    main()
