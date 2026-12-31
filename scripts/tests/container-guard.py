"""Exercise the host guard in the prepared ADR 002 QEMU lab only."""

import argparse
import json
import os
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "research/container-firewall")
)
import measure

DRIVER = "/usr/lib/palladium/driver"


def hook_stats(nonce):
    pin = f"/sys/fs/bpf/palladium/{nonce}/counts"
    items = json.loads(
        measure.run("sudo", "bpftool", "-j", "map", "dump", "pinned", pin)
    )
    if [item["formatted"]["key"] for item in items] != list(range(8)):
        raise RuntimeError("Unexpected counter map")
    return [item["formatted"]["value"] for item in items]


def driver(fields, step):
    return [
        "sudo",
        "-n",
        "env",
        *(f"PD_GUARD_{key}={value}" for key, value in fields.items()),
        f"PD_GUARD_STEP={step}",
        "timeout",
        "60",
        DRIVER,
        "--ignored",
        "--nocapture",
        "--exact",
        "host_guard",
    ]


@contextmanager
def admission(fields, *, terse=False):
    command = driver(fields, "admit")
    if terse:
        # Single-threaded libtest otherwise prefixes the readiness line.
        command.extend(("--format", "terse"))
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as gate:
        for line in gate.stdout:
            if line.strip() == "READY":
                break
        else:
            raise RuntimeError("Admission failed")
        try:
            yield gate
        finally:
            gate.communicate("DONE\n")
        if gate.returncode:
            raise RuntimeError("Admission ended during launch")


def verify_arrivals(side, reply, arrivals):
    for index, address in enumerate(measure.ADDRESSES):
        counts = arrivals[index * 2 : index * 2 + 2]
        if index % 2 == side:
            if min(counts) < 1 or reply[address] != ["reply", "reply"]:
                raise RuntimeError("Missing positive control")
        elif counts != [0, 0] or reply[address] != ["timeout", 1]:
            raise RuntimeError(
                "Denied packet reached the receiver or failed for another reason"
            )


def attempt(runtime, fields, phase):
    side = fields["SIDE"]
    nonce = fields["NONCE"]
    with admission(fields) as gate:
        before = hook_stats(nonce)
        sink = measure.sink_stats()
        if gate.poll() is not None:
            raise RuntimeError("Admission ended before launch")
        reply = json.loads(measure.run(*runtime, "start", "-a", fields["CONTAINER"]))
    measure.run(*driver(fields, "verify"))
    attempts = measure.delta(hook_stats(nonce), before)
    arrivals = measure.delta(measure.sink_stats(), sink)[8 * side : 8 * side + 8]
    print(
        fields["ENGINE"],
        fields["OWNER"],
        side,
        phase,
        attempts,
        arrivals,
        reply,
        flush=True,
    )
    if min(attempts) < 1:
        raise RuntimeError("Missing allow or drop at the guard")
    verify_arrivals(side, reply, arrivals)


def measure_side(engine, side):
    runtime = measure.ENGINES[engine]
    system = runtime[0] == "sudo"
    manager = ["sudo", "systemctl"] if system else ["systemctl", "--user"]
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    measure.run(*manager, "start", unit)
    container = measure.run(
        *runtime,
        "create",
        "--pull=never",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--network={measure.default_network(engine)}",
        f"--cgroup-parent={unit}",
        measure.IMAGE,
        "python",
        "-c",
        measure.CLIENT,
        str(side),
    )
    fields = {
        "OWNER": 0 if system else os.getuid(),
        "ENGINE": "docker" if engine in ("docker", "rootlesskit") else "podman",
        "NONCE": nonce,
        "SIDE": side,
        "CONTAINER": container,
    }
    try:
        # A separate process installs the guard and exits before admission.
        measure.run(*driver(fields, "install"))
        for phase in ("first", "restart"):
            attempt(runtime, fields, phase)
    finally:
        measure.run(*runtime, "rm", "-f", container)
    measure.run(*driver(fields, "retire"))
    measure.run(*manager, "stop", unit)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=measure.ENGINES)
    args = parser.parse_args()
    measure.check_guest()
    with ThreadPoolExecutor(2) as workers:
        trials = [workers.submit(measure_side, args.engine, side) for side in range(2)]
        for trial in trials:
            trial.result()


if __name__ == "__main__":
    main()
