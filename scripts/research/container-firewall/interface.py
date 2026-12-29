"""Counterexample to installing a veth hook in reaction to a start event."""

import argparse
import json
import re
import time
from contextlib import ExitStack

from measure import ENGINES, IMAGE, SINK, check_guest, default_network, run

# Use a separate port from the cgroup experiment and count SYNs at the receiver.
ATTEMPT = """
import socket, signal
signal.signal(signal.SIGTERM, lambda *_: exit(0))
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
    sock.settimeout(1.5)
    print(sock.connect_ex(("fdab::2", 27133)), flush=True)
"""


def links():
    return {
        item["ifindex"]: item["ifname"]
        for item in json.loads(run("ip", "-j", "link", "show", "type", "veth"))
    }


HOST = ["sudo", "nft"]
MATCH = "ip6 daddr fdab::2 tcp dport 27133 tcp flags & syn == syn counter"


def install(cleanup, command, family, name, rules):
    run(*command, "-f", "-", data=f"create table {family} {name}\n{rules}\n")
    cleanup.callback(run, *command, "delete", "table", family, name)


def packets(command, family, table, chain):
    result = json.loads(run(*command, "-j", "list", "chain", family, table, chain))
    (count,) = [
        expr["counter"]["packets"]
        for item in result["nftables"]
        if "rule" in item
        for expr in item["rule"]["expr"]
        if "counter" in expr
    ]
    return count


def observe():
    return (
        packets(SINK, "inet", "pdtest", "input"),
        packets(HOST, "inet", "pdtransit", "forward"),
        packets(HOST, "inet", "pdtransit", "output"),
    )


def compare(engine):
    runtime = ENGINES[engine]
    network = default_network(engine)
    before = links()
    cid = run(
        *runtime,
        "create",
        "--pull=never",
        f"--network={network}",
        IMAGE,
        "python",
        "-c",
        ATTEMPT + "import time; time.sleep(120)",
    )
    with ExitStack() as cleanup:
        cleanup.callback(run, *runtime, "rm", "-f", cid)
        created = links().keys() - before.keys()
        print(engine, "created", created, flush=True)
        if created:
            raise RuntimeError("Unexpected veth at create")
        install(
            cleanup,
            SINK,
            "inet",
            "pdtest",
            f"""
add chain inet pdtest input {{ type filter hook input priority -100; }}
add rule inet pdtest input {MATCH}
""",
        )
        install(
            cleanup,
            HOST,
            "inet",
            "pdtransit",
            f"""
add chain inet pdtransit forward {{ type filter hook forward priority -100; }}
add chain inet pdtransit output {{ type filter hook output priority -100; }}
add rule inet pdtransit forward {MATCH}
add rule inet pdtransit output {MATCH}
""",
        )
        run(*runtime, "start", cid)
        pid = run(*runtime, "inspect", "-f", "{{.State.Pid}}", cid)
        if not pid.isdecimal() or int(pid) <= 1:
            raise RuntimeError("No live container process")
        child = json.loads(run("sudo", "nsenter", "-t", pid, "-n", "ip", "-j", "link"))
        current = links()
        peers = current.keys() - before.keys()
        print(
            engine,
            "started",
            peers,
            "child",
            [(x["ifname"], x.get("link_index")) for x in child],
            flush=True,
        )
        for _ in range(10):
            first = run(*runtime, "logs", cid)
            if first:
                break
            time.sleep(1)
        if not first:
            raise RuntimeError("Missing first connect")
        initial = observe()
        print("before", first, "sink/forward/output", initial, flush=True)
        bridge = runtime[0] == "sudo"
        if initial != ((1, 1, 0) if bridge else (1, 0, 1)):
            raise RuntimeError("Missing or unexpected positive control")
        if bridge:
            if len(peers) != 1 or len(child) != 2:
                raise RuntimeError("Ambiguous interface")
            peer = next(iter(peers))
            device = current[peer]
            if not any(x.get("link_index") == peer for x in child) or not re.fullmatch(
                r"veth\w+", device
            ):
                raise RuntimeError("Unverified veth peer")
            install(
                cleanup,
                HOST,
                "netdev",
                "pd131",
                f"""
add chain netdev pd131 ingress {{ type filter hook ingress device "{device}" priority -10; }}
add rule netdev pd131 ingress ip6 daddr fdab::2 tcp dport 27133 counter drop
""",
            )
        elif peers:
            raise RuntimeError("Unexpected host veth for helper")
        second = run(*runtime, "exec", cid, "python", "-c", ATTEMPT)
        final = observe()
        drops = packets(HOST, "netdev", "pd131", "ingress") if bridge else 0
        print("after", second, "sink/forward/output", final, "drops", drops, flush=True)
        if bridge and (final != initial or drops < 1):
            raise RuntimeError("Missing interface drop or leaked SYN")
        if not bridge and final != (2, 0, 2):
            raise RuntimeError("Expected both helper attempts to reach the receiver")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=ENGINES)
    args = parser.parse_args()
    check_guest()
    compare(args.engine)
