"""Measure outbound traffic only in the throwaway guest created for this experiment."""

import argparse
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from traffic import ADDRESSES

IMAGE = "1acc583eae14dc672aeab2274861c1283ed5a631556b4417169588d4328a7f7a"
CLIENT = Path(__file__).with_name("traffic.py").read_text()
SINK = ["sudo", "ip", "netns", "exec", "pd131", "nft"]
ENGINES = {
    "docker": ["sudo", "docker"],
    "podman": ["sudo", "podman"],
    "rootlesskit": ["docker", "-H", f"unix:///run/user/{os.getuid()}/docker.sock"],
    "pasta": ["podman"],
    "slirp4netns": ["podman"],
}


def run(*args, data=None):
    cmd = subprocess.run(
        args, check=True, text=True, input=data, stdout=subprocess.PIPE
    )
    return cmd.stdout.strip()


def check_guest():
    if (
        os.getuid() == 0
        or run("systemd-detect-virt", "--vm") != "qemu"
        or not Path("/run/pd131").is_dir()
    ):
        raise RuntimeError("Use a prepared disposable QEMU guest")
    if any(
        key in os.environ
        for key in (
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "CONTAINER_HOST",
            "CONTAINER_CONNECTION",
        )
    ):
        raise RuntimeError("Use a clean login without runtime overrides")


def default_network(engine):
    return {
        "pasta": "pasta:-i,pdroute",
        "slirp4netns": "slirp4netns:enable_ipv6=true",
    }.get(engine, "pd131")


def counters():
    rules = [
        "create table inet pd131",
        "add chain inet pd131 input { type filter hook input priority -100; }",
    ]
    for side in range(2):
        for index, address in enumerate(ADDRESSES):
            family = "ip" if index < 2 else "ip6"
            for protocol in ("tcp", "udp"):
                syn = " tcp flags & syn == syn" if protocol == "tcp" else ""
                rules.append(
                    f"add rule inet pd131 input {family} daddr {address} "
                    f"{protocol} dport {27131 + side}{syn} counter"
                )
    run(*SINK, "-f", "-", data="\n".join(rules) + "\n")


def sink_stats():
    chain = json.loads(run(*SINK, "-j", "list", "chain", "inet", "pd131", "input"))
    stats = [
        expr["counter"]["packets"]
        for item in chain["nftables"]
        if "rule" in item
        for expr in item["rule"]["expr"]
        if "counter" in expr
    ]
    if len(stats) != 16:
        raise RuntimeError("Need exactly one receiver table")
    return stats


def guard(mode, side, target=None):
    slice_name = target or f"pd131{side}.slice"
    flags = ["--user"] if mode == "user" else []
    path = run("systemctl", *flags, "show", slice_name, "-p", "ControlGroup", "--value")
    pin = f"/sys/fs/bpf/pd131{mode}{side}"
    expected = json.loads(
        run("sudo", "bpftool", "-j", "prog", "show", "pinned", f"{pin}/guard")
    )
    attached = json.loads(
        run("sudo", "bpftool", "-j", "cgroup", "show", f"/sys/fs/cgroup{path}") or "[]"
    )
    if not path.endswith("/" + slice_name) or not any(
        hook["id"] == expected["id"] and hook["attach_type"] == "cgroup_inet_egress"
        for hook in attached
    ):
        raise RuntimeError("Refusing launch without the expected egress hook")
    return slice_name


def hook_stats(mode, side):
    pin = f"/sys/fs/bpf/pd131{mode}{side}/counts"
    items = json.loads(run("sudo", "bpftool", "-j", "map", "dump", "pinned", pin))
    return [item["formatted"]["value"] for item in items]


def delta(after, before):
    return [a - b for a, b in zip(after, before, strict=True)]


def verified(side, reply, attempts, arrived):
    if len(attempts) != 10 or min(attempts) < 1 or len(arrived) != 8:
        return False
    for index, address in enumerate(ADDRESSES):
        counts = arrived[index * 2 : index * 2 + 2]
        if index % 2 == side:
            if min(counts) < 1 or reply[address] != ["reply", "reply"]:
                return False
        elif counts != [0, 0] or reply[address] != ["timeout", 1]:
            return False
    return True


def measure(engine, network, side, once, extra=()):
    runtime = ENGINES[engine]
    mode = "system" if runtime[0] == "sudo" else "user"
    slice_name = guard(mode, side)
    topology = [f"--network={network}"] if network else []
    cid = run(
        *runtime,
        "create",
        "--pull=never",
        *topology,
        *extra,
        f"--cgroup-parent={slice_name}",
        IMAGE,
        "python",
        "-c",
        CLIENT,
        str(side),
    )
    try:
        valid = True
        for phase in ("first",) if once else ("first", "restart"):
            guard(mode, side)
            sink = sink_stats()
            hook = hook_stats(mode, side)
            reply = json.loads(run(*runtime, "start", "-a", cid))
            attempts = delta(hook_stats(mode, side), hook)
            arrived = delta(sink_stats(), sink)
            start = 8 * side
            received = arrived[start : start + 8]
            passed = verified(side, reply, attempts, received)
            print(
                engine,
                network,
                side,
                phase,
                reply,
                "hook",
                attempts,
                "sink",
                received,
                "verified",
                passed,
                flush=True,
            )
            valid &= passed
        return valid
    finally:
        run(*runtime, "rm", "-f", cid)


def pair(engine, network, once, extra=()):
    with ThreadPoolExecutor(2) as workers:
        trials = [
            workers.submit(measure, engine, network, side, once, extra)
            for side in range(2)
        ]
        return all([trial.result() for trial in trials])


def scenario(engine, network, once):
    runtime = ENGINES[engine]
    if network == "reuse" and engine == "docker":
        flags = ["--name=pd131repeat", "--ip=172.26.0.40"]
        return all([measure(engine, "pd131", side, True, flags) for side in range(2)])
    if network == "shared" and engine == "docker":
        anchor = run(
            *runtime,
            "run",
            "--pull=never",
            "--network=pd131",
            "-d",
            IMAGE,
            "sleep",
            "180",
        )
        try:
            return pair(engine, "container:" + anchor, once)
        finally:
            run(*runtime, "rm", "-f", anchor)
    if network == "multi" and engine == "docker":
        alternative = run(*runtime, "network", "create", "--internal", "pd131alt")
        try:
            return pair(engine, "pd131", once, ["--network=pd131alt"])
        finally:
            run(*runtime, "network", "rm", alternative)
    if network == "pod" and engine == "podman":
        pod = run(
            *runtime,
            "pod",
            "create",
            "--share=net",
            "--share-parent=false",
            "--network=pd131",
            "--name=pd131pod",
        )
        try:
            return pair(engine, None, once, ["--pod", pod])
        finally:
            run(*runtime, "pod", "rm", "-f", pod)
    if network in {"shared", "multi", "pod", "reuse"}:
        raise ValueError("Unsupported experiment for this runtime")
    return pair(engine, network, once)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=[*ENGINES, "init", "negative"])
    parser.add_argument(
        "--network",
        choices=["host", "pd131", "pasta", "shared", "multi", "pod", "reuse"],
    )
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    check_guest()
    if args.engine == "negative":
        for target in ("system.slice", "pd1311.slice"):
            try:
                guard("system", 0, target)
            except RuntimeError as error:
                print(target, error)
            else:
                raise RuntimeError("Missing or stale hook passed admission")
        return
    if args.engine == "init":
        counters()
        return
    network = args.network or default_network(args.engine)
    if not scenario(args.engine, network, args.once):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
