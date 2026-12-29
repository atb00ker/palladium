"""Private host and same-bridge echo receivers for the rootful launch fixture."""

import json
import secrets
import subprocess
import time
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace

import measure

PORT = 28138


def program(addresses, command):
    # Reuse the standalone traffic workload without installing it in the image.
    return (
        "__name__ = 'bridge'\nimport signal, sys\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        + measure.CLIENT
        + f"\nADDRESSES = {addresses!r}\n{command}"
    )


@contextmanager
def receiver(nft, addresses):
    name = "pd138_" + secrets.token_hex(8)
    rules = [
        f"create table inet {name}",
        f"add chain inet {name} input {{ type filter hook input priority -100; }}",
    ]
    for port in (PORT, PORT + 1):
        for family, address in zip(("ip", "ip6"), addresses, strict=True):
            for protocol in ("tcp", "udp"):
                syn = " tcp flags & syn == syn" if protocol == "tcp" else ""
                rules.append(
                    f"add rule inet {name} input {family} daddr {address} "
                    f"{protocol} dport {port}{syn} counter"
                )
    measure.run(*nft, "-f", "-", data="\n".join(rules) + "\n")

    def snapshot():
        chain = json.loads(
            measure.run(*nft, "-j", "list", "chain", "inet", name, "input")
        )
        counts = [
            expr["counter"]["packets"]
            for item in chain["nftables"]
            if "rule" in item
            for expr in item["rule"]["expr"]
            if "counter" in expr
        ]
        if len(counts) != 8:
            raise RuntimeError("Missing receiver counters")
        return counts

    try:
        yield snapshot
    finally:
        measure.run(*nft, "delete", "table", "inet", name)


@contextmanager
def bridge(engine):
    subnet = 26 if engine == "docker" else 27
    host = [f"172.{subnet}.0.1", f"fdff:{subnet}::1"]
    peer = [f"172.{subnet}.0.80", f"fdff:{subnet}::80"]
    addresses = [host[0], peer[0], host[1], peer[1]]
    with ExitStack() as cleanup:
        container = measure.run(
            "sudo",
            engine,
            "run",
            "-d",
            "--pull=never",
            "--network=pd131",
            f"--ip={peer[0]}",
            f"--ip6={peer[1]}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            measure.IMAGE,
            "python",
            "-c",
            program(peer, f"serve({PORT})"),
        )
        cleanup.callback(measure.run, "sudo", engine, "rm", "-f", container)
        deadline = time.monotonic() + 30
        while measure.run("sudo", engine, "logs", container) != "ready":
            if time.monotonic() > deadline:
                raise RuntimeError("Bridge peer did not become ready")
            time.sleep(0.5)
        pid = measure.run(
            "sudo", engine, "inspect", "--format", "{{.State.Pid}}", container
        )
        if not pid.isdecimal() or int(pid) <= 1:
            raise RuntimeError("Missing peer namespace")
        listener = cleanup.enter_context(
            subprocess.Popen(
                ["python3", "-c", program(host, f"serve({PORT})")],
                stdout=subprocess.PIPE,
                text=True,
            )
        )
        cleanup.callback(listener.terminate)
        if listener.stdout.readline().strip() != "ready":
            raise RuntimeError("Host receiver unavailable")
        local = cleanup.enter_context(receiver(["sudo", "nft"], host))
        remote = cleanup.enter_context(
            receiver(["sudo", "nsenter", "-t", pid, "-n", "nft"], peer)
        )

        def sink_stats():
            a, b = local(), remote()
            return [
                count
                for i in range(0, 8, 2)
                for count in (*a[i : i + 2], *b[i : i + 2])
            ]

        yield SimpleNamespace(
            ADDRESSES=addresses,
            CLIENT=program(addresses, f"client(int(sys.argv[1]), {PORT})"),
            SITES=host,
            sink_stats=sink_stats,
        )
