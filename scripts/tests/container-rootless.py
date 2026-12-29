"""Exercise the unprivileged wrapper and host verifier in the prepared ADR 002 guest."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "research/container-firewall"))
import measure

WRAPPER = "/usr/lib/palladium/palladium-rootless"
PRIVATE = Path("/run/palladium-rootless/assignments")
SINK = ["sudo", "-n", "ip", "netns", "exec", "pd131", "nft"]
TABLE = "pd137private"
PORT = 29131
CLIENT = measure.CLIENT.replace("27131", str(PORT)).replace("27132", str(PORT + 1))


def admin(action, container):
    measure.run("sudo", "-n", WRAPPER, action, str(os.getuid()), container)


def assignment(container, engine, nonce, side, generation):
    document = {
        "engine": "docker" if engine == "rootlesskit" else "podman",
        "owner_uid": os.getuid(),
        "home": str(Path.home()),
        "target": {"kind": "container", "id": container},
        "container_id": container,
        "nonce": list(bytes.fromhex(nonce)),
        "generation": generation,
        "rule": {"mode": "limit", "sites": measure.ADDRESSES[side::2]},
    }
    with tempfile.NamedTemporaryFile(mode="w") as source:
        json.dump(document, source)
        source.flush()
        measure.run("sudo", "-n", "install", "-m600", source.name, plan_path(container))


def plan_path(container):
    return str(PRIVATE / f"{os.getuid()}-{container}.json")


def setup_receiver():
    rules = [f"create table inet {TABLE}", f"add chain inet {TABLE} input {{ type filter hook input priority -99; }}"]
    for side in range(2):
        for index, address in enumerate(measure.ADDRESSES):
            family = "ip6" if ":" in address else "ip"
            for step, transport in enumerate(("tcp", "udp")):
                counter = f"probe{side * 8 + index * 2 + step}"
                rules.append(f"add counter inet {TABLE} {counter}")
                rules.append(
                    f"add rule inet {TABLE} input {family} daddr {address} {transport} dport {PORT + side} counter name {counter}"
                )
    measure.run(*SINK, "-f", "-", data="\n".join(rules) + "\n")
    measure.run(
        "sudo", "-n", "systemd-run", "--unit=pd137-private-receiver", "--collect",
        "ip", "netns", "exec", "pd131", "python3", "-u", "-c", CLIENT, "serve",
    )


def receiver(side):
    rows = json.loads(measure.run(*SINK, "-j", "list", "counters", "inet", TABLE))["nftables"]
    counters = {entry["counter"]["name"]: entry["counter"]["packets"] for entry in rows if "counter" in entry}
    return [counters[f"probe{side * 8 + index}"] for index in range(8)]


def guard_counters(nonce):
    path = f"/sys/fs/bpf/palladium/{nonce}/counts"
    items = json.loads(measure.run("sudo", "-n", "bpftool", "-j", "map", "dump", "pinned", path))
    assert [entry["formatted"]["key"] for entry in items] == list(range(8))
    return [entry["formatted"]["value"] for entry in items]


def refuse(runtime, container, side, nonce, phase):
    baseline = receiver(side)
    guard = guard_counters(nonce)
    command = subprocess.run([*runtime, "start", "-a", container], capture_output=True, text=True, timeout=40)
    if command.returncode == 0 or receiver(side) != baseline or guard_counters(nonce) != guard or command.stdout.strip():
        raise RuntimeError(f"{phase} launch was not contained")
    print(phase, "refused", flush=True)


def launch(runtime, container, side, nonce, phase):
    before_guard = guard_counters(nonce)
    before_receiver = receiver(side)
    admin("arm", container)
    reply = json.loads(measure.run(*runtime, "start", "-a", container))
    seen = measure.delta(receiver(side), before_receiver)
    counted = measure.delta(guard_counters(nonce), before_guard)
    print(phase, f"sibling {side}", reply, counted, seen, flush=True)
    if min(counted) < 1:
        raise RuntimeError(f"{phase}: missing allow or deny action on the kernel hook")
    for index, address in enumerate(measure.ADDRESSES):
        counts = seen[index * 2 : index * 2 + 2]
        if index % 2 == side:
            if min(counts) < 1 or reply[address] != ["reply", "reply"]:
                raise RuntimeError(f"{phase}: missing positive control for {address}")
        elif counts != [0, 0] or reply[address] != ["timeout", 1]:
            raise RuntimeError(f"{phase}: denied traffic was not contained for {address}")


def host_control(instances):
    before = [guard_counters(nonce) for _, _, nonce, _ in instances]
    reply = json.loads(measure.run(sys.executable, "-c", CLIENT, "0"))
    after = [guard_counters(nonce) for _, _, nonce, _ in instances]
    if before != after or any(reply[address] != ["reply", "reply"] for address in measure.ADDRESSES):
        raise RuntimeError("An unrelated host process lost access or entered a workload guard")
    print("same-owner host process reached all controls outside the guards", flush=True)


def create(runtime, engine, side, nonce, unit):
    flags = ["--runtime=pd137-gate"] if engine == "rootlesskit" else [
        f"--runtime={WRAPPER}", "--cgroups=no-conmon",
    ]
    return measure.run(
        *runtime, "create", *flags, "--pull=never", "--ipc=private", "--restart=no",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        f"--network={measure.default_network(engine)}", f"--cgroup-parent={unit}",
        f"--name=pd137-private-{nonce}", measure.IMAGE, "python", "-c", CLIENT, str(side),
    )


def matrix(engine):
    runtime = measure.ENGINES[engine]
    instances = []
    removed = set()
    try:
        for side in range(2):
            nonce = secrets.token_hex(16)
            unit = f"palladium{nonce}.slice"
            measure.run("systemctl", "--user", "start", unit)
            container = create(runtime, engine, side, nonce, unit)
            instances.append((container, side, nonce, unit))
            assignment(container, engine, nonce, side, 1)
            admin("install", container)
        host_control(instances)
        first, first_side, first_nonce, first_unit = instances[0]
        refuse(runtime, first, first_side, first_nonce, "missing permit")
        admin("arm", first)
        assignment(first, engine, first_nonce, first_side, 2)
        try:
            refuse(runtime, first, first_side, first_nonce, "stale permit")
        finally:
            assignment(first, engine, first_nonce, first_side, 1)
        for container, side, nonce, _ in instances:
            launch(runtime, container, side, nonce, "first start")
            refuse(runtime, container, side, nonce, "unverified restart")
            launch(runtime, container, side, nonce, "explicitly rearmed restart")
        measure.run(*runtime, "rm", "-f", first)
        removed.add(first)
        replacement = create(runtime, engine, first_side, first_nonce, first_unit)
        try:
            if replacement == first:
                raise RuntimeError("Replacement reused the original runtime identity")
            refuse(runtime, replacement, first_side, first_nonce, "unassigned same-name replacement")
        finally:
            measure.run(*runtime, "rm", "-f", replacement)
    finally:
        for container, _, _, unit in instances:
            if container not in removed:
                measure.run(*runtime, "rm", "-f", container)
            admin("disarm", container)
            admin("retire", container)
            measure.run("sudo", "-n", "unlink", plan_path(container))
            measure.run("systemctl", "--user", "stop", unit)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=("pasta", "slirp4netns", "rootlesskit"))
    args = parser.parse_args()
    measure.check_guest()
    setup_receiver()
    try:
        matrix(args.engine)
    finally:
        measure.run("sudo", "-n", "systemctl", "stop", "pd137-private-receiver.service")
        measure.run(*SINK, "delete", "table", "inet", TABLE)


if __name__ == "__main__":
    main()
