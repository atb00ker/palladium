"""Measure existing guard behavior on DNAT replies, outside the OCI launch profile."""

import argparse
import json
import runpy
import secrets
import subprocess
import sys
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "research/container-firewall")
)
import measure
import published

GUARD = runpy.run_path(str(Path(__file__).with_name("container-guard.py")))
driver = GUARD["driver"]
hook_stats = GUARD["hook_stats"]
SERVICE = Path(published.__file__).read_text()


@contextmanager
def observe():
    name = "pd138_" + secrets.token_hex(8)
    rules = [
        f"create table inet {name}",
        f"add chain inet {name} forward {{ type filter hook forward priority -100; }}",
    ]
    for family, host, client in zip(
        ("ip", "ip6"), published.HOSTS, published.CLIENTS, strict=True
    ):
        for proto in ("tcp", "udp"):
            for direction, field in [("original", "dport"), ("reply", "sport")]:
                rules.append(
                    f"add rule inet {name} forward ct direction {direction} "
                    f"ct status dnat ct original {family} daddr {host} "
                    f"ct original {family} saddr {client} ct original proto-dst {published.PORT} "
                    f"{proto} {field} {published.INTERNAL} counter"
                )
        rules.append(
            f"add rule inet {name} forward ct direction original {family} daddr {client} "
            f"udp sport {published.INTERNAL} udp dport {published.EXTRA} counter"
        )
    for hook in ("input", "output"):
        rules.append(
            f"add chain inet {name} {hook} {{ type filter hook {hook} priority -100; }}"
        )
        for proto in ("tcp", "udp"):
            if hook == "input":
                match = f"ip6 saddr {published.CLIENTS[1]} ip6 daddr {published.HOSTS[1]} {proto} dport {published.PORT}"
            else:
                match = f"ip6 saddr {published.PROXY6} ip6 daddr fdff:26::/64 {proto} dport {published.INTERNAL}"
            rules.append(f"add rule inet {name} {hook} {match} counter")
    measure.run("sudo", "nft", "-f", "-", data="\n".join(rules) + "\n")

    def snapshot():
        chain = json.loads(
            measure.run("sudo", "nft", "-j", "list", "table", "inet", name)
        )
        counts = [
            expr["counter"]["packets"]
            for item in chain["nftables"]
            if "rule" in item
            for expr in item["rule"]["expr"]
            if "counter" in expr
        ]
        if len(counts) != 14:
            raise RuntimeError("Missing forwarding counters")
        return counts

    try:
        yield snapshot
    finally:
        measure.run("sudo", "nft", "delete", "table", "inet", name)


def attempt(fields, phase, observer=None):
    nonce = fields["NONCE"]
    container = fields["CONTAINER"]
    runtime = ["sudo", fields["ENGINE"]]
    with subprocess.Popen(
        driver(fields, "admit"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as gate:
        for line in gate.stdout:
            if line.strip() == "READY":
                break
        else:
            raise RuntimeError("Missing admission")
        if gate.poll() is not None:
            raise RuntimeError("Expired admission")
        measure.run(*runtime, "start", container)
        gate.communicate("DONE\n")
        if gate.returncode:
            raise RuntimeError("Admission ended before launch")
    try:
        measure.run(*driver(fields, "verify"))
        deadline = time.monotonic() + 20
        launches = 1 if phase == "first" else 2
        while (
            measure.run(*runtime, "logs", container).splitlines().count("ready")
            != launches
        ):
            if time.monotonic() > deadline:
                raise RuntimeError("Missing service listener")
            time.sleep(0.5)
        observations = observer(fields) if observer is not None else nullcontext()
        with observe() as snapshot, observations as verify_observations:
            before = hook_stats(nonce)
            replies = json.loads(
                measure.run(
                    "sudo",
                    "ip",
                    "netns",
                    "exec",
                    "pd131",
                    "python3",
                    "-c",
                    SERVICE,
                    "probe",
                )
            )
            counts = snapshot()
            if verify_observations is not None:
                verify_observations(counts)
            attempts = measure.delta(hook_stats(nonce), before)
        print(
            fields["ENGINE"],
            fields["SIDE"],
            phase,
            counts,
            attempts,
            replies,
            flush=True,
        )
        events = (
            measure.run(*runtime, "logs", container)
            .split("ready")[-1]
            .strip()
            .splitlines()
        )
        print(events, flush=True)
    finally:
        measure.run(*runtime, "stop", "--time=1", container)
    measure.run(*driver(fields, "verify"))
    verify(
        fields["SIDE"] == 0,
        fields["ENGINE"] == "docker",
        replies,
        counts,
        attempts,
        events,
    )


def verify(allowed, proxy6, replies, counts, attempts, events):
    # This fixture expects Docker 26's default proxy on IPv6, direct DNAT elsewhere.
    # An unexpected path is a failed measurement.
    local = counts[10:]
    if (proxy6 and min(local) < 1) or (not proxy6 and any(local)):
        raise RuntimeError("Incorrect host input/output path")
    for index, client in enumerate(published.CLIENTS):
        proxy = proxy6 and index == 1
        can_reply = not allowed if proxy else allowed
        sender = published.PROXY6 if proxy else client
        forward = counts[index * 5 : index * 5 + 5]
        if proxy:
            if any(forward[:4]):
                raise RuntimeError("Unexpected DNAT on proxy path")
        else:
            if min(forward[0], forward[2]) < 1:
                raise RuntimeError("Missing inbound DNAT")
            if (forward[1] > 0) != allowed or (forward[3] > 0) != allowed:
                raise RuntimeError("Unexpected forwarded reply")
        if (forward[4] > 0) != allowed or f"observed {sender}" not in events:
            raise RuntimeError("Unexpected sender or new datagram")
        missing = "response timeout" if proxy else "connect timeout"
        expected = ["reply", "reply"] if can_reply else [missing, "response timeout"]
        expected.append("extra" if allowed else "absent")
        if replies[index * 3 : index * 3 + 3] != expected:
            raise RuntimeError("Unexpected client result")
        tcp_drop, tcp_allow, udp_drop, udp_allow = attempts[index * 4 : index * 4 + 4]
        if (tcp_allow > 0) != can_reply or (tcp_drop > 0) == can_reply:
            raise RuntimeError("Unexpected TCP egress decisions")
        if udp_allow != int(can_reply) + int(allowed) or udp_allow + udp_drop != 2:
            raise RuntimeError("Unexpected UDP egress decisions")


def trial(engine, side, *, phases=("first", "restart"), observer=None, mark_receive=False, mark_tcp=False):
    mode = "serve-shadow" if mark_receive else "serve"
    if mark_tcp:
        mode = "serve-tcp"
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    measure.run("sudo", "systemctl", "start", unit)
    ports = [
        f"--publish={host}:{published.PORT}:{published.INTERNAL}/{proto}"
        for host in (published.HOSTS[0], f"[{published.HOSTS[1]}]")
        for proto in ("tcp", "udp")
    ]
    container = measure.run(
        "sudo",
        engine,
        "create",
        "--pull=never",
        "--network=pd131",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--cgroup-parent={unit}",
        *ports,
        measure.IMAGE,
        "python",
        "-c",
        SERVICE,
        mode,
    )
    fields = {
        "OWNER": 0,
        "ENGINE": engine,
        "NONCE": nonce,
        "SIDE": side,
        "CONTAINER": container,
    }
    try:
        measure.run(*driver(fields, "install"))
        for phase in phases:
            attempt(fields, phase, observer)
    finally:
        measure.run("sudo", engine, "rm", "-f", container)
        measure.run(*driver(fields, "retire"))
        measure.run("sudo", "systemctl", "stop", unit)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", choices=["docker", "podman"])
    args = parser.parse_args()
    measure.check_guest()
    for side in range(2):
        trial(args.engine, side)
