#!/usr/bin/env python3
"""Exercise the v2 output transaction inside disposable network and PID namespaces."""

import ipaddress
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


LINKS = (
    ("lan0", "192.168.134.0/24", "fd42:134::/64"),
    ("tailscale0", "100.64.134.0/24", "fd7a:115c:a1e0:134::/64"),
    ("uplink0", "198.51.100.0/24", "2001:db8:134::/64"),
)
TCP_PORT = 18080
SSH_PORT = 19022
DNS_PORT = 53
SCRIPT = str(Path(__file__).resolve())
PYTHON = str(Path(sys.executable).resolve())


def addresses(network, index):
    prefix = ipaddress.ip_network(network)
    return str(prefix[index]), f"{prefix[index]}/{prefix.prefixlen}"


def run(*arguments):
    subprocess.run(arguments, check=True)


def ready(process):
    readable, _, _ = select.select([process.stdout], [], [], 10)
    assert readable and process.stdout.readline().strip() == "READY"


def enter_cgroup(path, ordinary):
    (path / "cgroup.procs").write_text(str(os.getpid()))
    if ordinary:
        os.setgid(65534)
        os.setuid(65534)


def serve(hosts, ports):
    def echo_tcp(client):
        with client:
            while payload := client.recv(64):
                client.sendall(payload)

    def listen(listener):
        while True:
            if listener.type == socket.SOCK_STREAM:
                client, _ = listener.accept()
                threading.Thread(target=echo_tcp, args=(client,), daemon=True).start()
            else:
                payload, address = listener.recvfrom(64)
                listener.sendto(payload, address)

    for host in hosts:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for port in ports:
            kind = socket.SOCK_DGRAM if port == DNS_PORT else socket.SOCK_STREAM
            listener = socket.socket(family, kind)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((host, port))
            if kind == socket.SOCK_STREAM:
                listener.listen()
            threading.Thread(target=listen, args=(listener,), daemon=True).start()
    print("READY", flush=True)
    threading.Event().wait()


def probe(host, port, held):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    kind = socket.SOCK_DGRAM if port == DNS_PORT else socket.SOCK_STREAM
    with socket.socket(family, kind) as client:
        client.settimeout(0.7)
        try:
            client.connect((host, port))
            if held:
                print("READY", flush=True)
                assert sys.stdin.readline() == "SEND\n"
            client.sendall(b"a")
            return 0 if client.recv(1) == b"a" else 2
        except (TimeoutError, ConnectionError):
            return 1


def verify(driver, path, groups, processes):
    def start(arguments, *, group=None, ordinary=False, held=False, environment=None):
        process = subprocess.Popen(
            arguments,
            preexec_fn=(lambda: enter_cgroup(group, ordinary)) if group else None,
            stdin=subprocess.PIPE if held else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
            env=environment,
        )
        processes.append(process)
        return process

    peer = start(["unshare", "--net", PYTHON, SCRIPT, "--peer"])
    ready(peer)
    peer_net = ["nsenter", "--target", str(peer.pid), "--net"]
    run("ip", "link", "set", "lo", "up")
    run(*peer_net, "ip", "link", "set", "lo", "up")
    for index, (interface, *networks) in enumerate(LINKS):
        other = f"peer{index}"
        run("ip", "link", "add", interface, "type", "veth", "peer", "name", other)
        run("ip", "link", "set", other, "netns", str(peer.pid))
        for commands, device, host in (([], interface, 1), (peer_net, other, 2)):
            run(*commands, "ip", "link", "set", device, "up")
            for network in networks:
                address, address_with_prefix = addresses(network, host)
                nodad = ["nodad"] if ":" in address else []
                run(*commands, "ip", "address", "add", address_with_prefix, "dev", device, *nodad)

    for name in ("allowed", "blocked", "management"):
        shutil.copy2(PYTHON, path / name)
    probe_script = path / "probe.py"
    shutil.copyfile(SCRIPT, probe_script)
    probe_script.chmod(0o644)
    remote = start([*peer_net, PYTHON, SCRIPT, "--serve", "::,0.0.0.0", str(TCP_PORT), str(DNS_PORT)])
    loopback = start([path / "allowed", SCRIPT, "--serve", "::1,127.0.0.1", str(TCP_PORT), str(DNS_PORT)])
    management = start(
        [path / "management", SCRIPT, "--serve", "::,0.0.0.0", str(SSH_PORT), str(SSH_PORT + 1)],
        group=groups["management"],
    )
    for server in (remote, loopback, management):
        ready(server)

    queue = start([driver, "--ignored", "--nocapture", "address_policy_queue"], environment={
        **os.environ,
        "PALLADIUM_V2_FIXTURE": str(path),
    })
    deadline = time.monotonic() + 10
    while not (path / "ready").exists():
        assert queue.poll() is None, "fixture NFQUEUE consumer exited"
        assert time.monotonic() < deadline, "fixture NFQUEUE consumer did not bind"
        time.sleep(0.05)

    def load(phase):
        (path / "phase").write_text(phase)
        run("nft", "-f", str(path / f"{phase}.nft"))

    def check(executable, host, port=TCP_PORT, expected=True, *, group="session", ordinary=True,
              remote_client=False, held=False):
        command = [executable, probe_script, "--probe", host, str(port), str(int(held))]
        process = start([*peer_net, *command] if remote_client else command,
                        group=None if remote_client else groups[group], ordinary=ordinary, held=held)
        if held:
            ready(process)
            return process
        assert process.wait(timeout=10) == int(not expected), (str(executable), host, port, expected)
        return None

    allowed = path / "allowed"
    blocked = path / "blocked"
    peers = [addresses(network, 2)[0] for _, *networks in LINKS for network in networks]
    local = ["127.0.0.1", "::1"]
    manager = [addresses(network, 1)[0] for network in LINKS[0][1:]]

    # Keep conntrack on before the first management connection, independently of
    # Palladium. Activation has to preserve this table and its established state.
    subprocess.run(["nft", "-f", "-"], input="""
table inet fixture_tracking {
    chain output {
        type filter hook output priority filter - 1; policy accept;
        ct state established counter
    }
}
""", text=True, check=True)
    load("v1")
    for index, host in enumerate(peers + local):
        check(blocked, host, expected=index not in (4, 5))
        check(blocked, host, DNS_PORT)
    held_peers = [check(blocked, host, held=True) for host in peers[:4]]
    held_replies = [check(PYTHON, host, SSH_PORT, remote_client=True, held=True) for host in manager]
    print("PASS v1 retains LAN, VPN, loopback and DNS allowances")

    load("v2")
    for interface, *_ in LINKS:
        run("ip", "-6", "neigh", "flush", "dev", interface)
    for host in peers:
        check(allowed, host)
        check(blocked, host, expected=False)
        check(PYTHON, host)
    for host in peers + local:
        check(allowed, host, DNS_PORT)
        check(blocked, host, DNS_PORT, expected=False)
        check(PYTHON, host, DNS_PORT)
    for host in manager:
        check(PYTHON, host, SSH_PORT, remote_client=True)
        check(PYTHON, host, SSH_PORT + 1, expected=False, remote_client=True)
    check(blocked, peers[0], ordinary=False, expected=False)
    check(blocked, local[1], DNS_PORT, ordinary=False, expected=False)
    for process, status in [(p, 1) for p in held_peers] + [(p, 0) for p in held_replies]:
        process.communicate("SEND\n", timeout=10)
        assert process.returncode == status
    print("PASS v2 applies fresh and existing workload verdicts on both IP families")
    print("PASS v2 preserves scoped IPv4 and IPv6 management replies and IPv6 neighbor discovery")

    for index, host in enumerate(peers):
        # A cached desktop identity takes precedence over the blocked executable. The
        # explicit LAN addresses decide in the kernel, even with no queue consumer.
        check(blocked, host, group="desktop", expected=index in (0, 1))
    load("v1")
    for index, host in enumerate(peers + local):
        check(blocked, host, expected=index not in (4, 5))
        check(blocked, host, DNS_PORT)
    print("PASS restoring the v1 transaction restores the legacy decisions")

    load("v2")
    queue.terminate()
    queue.wait(timeout=10)
    check(allowed, peers[0], expected=False)
    check(blocked, peers[0], group="desktop")
    check(blocked, peers[2], group="desktop", expected=False)
    for host in manager:
        check(PYTHON, host, SSH_PORT, remote_client=True)
    print("PASS queue loss preserves kernel decisions and configured management replies")


def isolated(driver, caller_net):
    assert os.readlink("/proc/self/ns/net") != caller_net, "requires a fresh network namespace"
    with tempfile.TemporaryDirectory(prefix="palladium-v2-") as temporary:
        path = Path(temporary)
        path.chmod(0o755)
        processes = []
        parent = Path("/sys/fs/cgroup") / path.name
        parent.mkdir()
        groups = {name: parent / name for name in ("session", "desktop", "management")}
        try:
            (path / "cgroup").write_text(path.name)
            for group in groups.values():
                group.mkdir()
            verify(driver, path, groups, processes)
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
            for group in groups.values():
                if group.exists():
                    group.rmdir()
            parent.rmdir()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--serve", hosts, *ports]:
            serve(hosts.split(","), [int(port) for port in ports])
        case ["--probe", host, port, held]:
            sys.exit(probe(host, int(port), bool(int(held))))
        case ["--peer"]:
            print("READY", flush=True)
            threading.Event().wait()
        case ["--isolated", driver, caller_net]:
            isolated(driver, caller_net)
        case [driver]:
            assert os.geteuid() == 0, "run inside a disposable Linux guest as root"
            run("unshare", "--net", "--pid", "--fork", "--mount-proc", PYTHON, SCRIPT,
                "--isolated", str(Path(driver).resolve()), os.readlink("/proc/self/ns/net"))
        case _:
            sys.exit("usage: firewall-linux-v2.py <palladium_firewalld test binary>")
