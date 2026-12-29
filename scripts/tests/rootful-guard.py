"""Exercise the administrator-installed interlock through real rootful engines."""

import argparse
import json
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "research/container-firewall")
)
import measure

RUNTIME = "/usr/lib/palladium/palladium-rootful"


def counters(nonce):
    pin = f"/sys/fs/bpf/palladium/{nonce}/counts"
    rows = json.loads(
        measure.run("sudo", "bpftool", "-j", "map", "dump", "pinned", pin)
    )
    counts = {row["formatted"]["key"]: row["formatted"]["value"] for row in rows}
    return [counts[index] for index in range(8)]


def refused(engine, container, nonce, side, fixture):
    before = counters(nonce)
    sink = fixture.sink_stats()
    rejected = subprocess.run(
        ["sudo", engine, "start", "-a", container],
        check=False,
        capture_output=True,
        timeout=60,
    )
    if (
        rejected.returncode == 0
        or b"Palladium: The host assignment or one-use start approval is missing or stale"
        not in rejected.stderr
        or rejected.stdout
        or counters(nonce) != before
        or any(measure.delta(fixture.sink_stats(), sink)[8 * side : 8 * side + 8])
    ):
        raise RuntimeError("An unarmed launch was not held before egress")


def attempt(engine, container, nonce, side, phase, fixture):
    measure.run("sudo", RUNTIME, "arm", container)
    before = counters(nonce)
    sink = fixture.sink_stats()
    reply = json.loads(measure.run("sudo", engine, "start", "-a", container))
    attempts = measure.delta(counters(nonce), before)
    arrivals = measure.delta(fixture.sink_stats(), sink)[8 * side : 8 * side + 8]
    print(engine, side, phase, attempts, arrivals, reply, flush=True)
    if min(attempts) < 1:
        raise RuntimeError("Missing allow or drop at the guard")
    for index, address in enumerate(fixture.ADDRESSES):
        counts = arrivals[index * 2 : index * 2 + 2]
        if index % 2 == side:
            if min(counts) < 1 or reply[address] != ["reply", "reply"]:
                raise RuntimeError("Missing allowed control")
        elif counts != [0, 0] or reply[address] != ["timeout", 1]:
            raise RuntimeError("Incorrect denial at workload or receiver")


def trial(engine, side, fixture):
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    measure.run("sudo", "systemctl", "start", unit)
    runtime = (
        ["--runtime=palladium"]
        if engine == "docker"
        else [f"--runtime={RUNTIME}", "--cgroups=no-conmon"]
    )
    container = measure.run(
        "sudo",
        engine,
        "create",
        "--pull=never",
        "--network=pd131",
        "--ipc=private",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--cgroup-parent={unit}",
        *runtime,
        measure.IMAGE,
        "python",
        "-c",
        fixture.CLIENT,
        str(side),
    )
    if len(container) != 64 or any(
        char not in "0123456789abcdef" for char in container
    ):
        raise RuntimeError("Missing container ID")
    assignment = {
        "engine": engine,
        "container_id": container,
        "image_id": measure.IMAGE,
        "target": {"kind": "container", "id": str(side) * 64},
        "nonce": list(bytes.fromhex(nonce)),
        "network": "pd131",
        "generation": 1,
        "rule": {
            "mode": "except" if side else "limit",
            "sites": getattr(fixture, "SITES", ["10.211.0.0/24", "fdab::2"]),
        },
    }
    path = f"/run/palladium-rootful/{container}.json"
    measure.run(
        "sudo", "install", "-m600", "/dev/stdin", path, data=json.dumps(assignment)
    )
    try:
        measure.run("sudo", RUNTIME, "install", container)
        measure.run("sudo", RUNTIME, "arm", container)
        measure.run("sudo", RUNTIME, "cancel", container)
        for phase in ["first", "restart"]:
            attempt(engine, container, nonce, side, phase, fixture)
        refused(engine, container, nonce, side, fixture)
        print(engine, side, "unarmed repeat refused", flush=True)
    finally:
        measure.run("sudo", engine, "rm", "-f", container)
    measure.run("sudo", RUNTIME, "retire", container)
    measure.run("sudo", "systemctl", "stop", unit)
    measure.run("sudo", "rm", path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=["docker", "podman"])
    parser.add_argument("--bridge", action="store_true")
    args = parser.parse_args()
    measure.check_guest()
    endpoints = nullcontext(measure)
    if args.bridge:
        from rootful_bridge import bridge

        endpoints = bridge(args.engine)
    with endpoints as fixture, ThreadPoolExecutor(2) as workers:
        trials = [
            workers.submit(trial, args.engine, side, fixture) for side in range(2)
        ]
        for result in trials:
            result.result()


if __name__ == "__main__":
    main()
