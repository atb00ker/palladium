#!/usr/bin/env python3
"""Exercise the v2 output transaction inside disposable network and PID namespaces."""

import ipaddress
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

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


def verify_exit(peer_net, allowed, blocked, check):
    # The outer entry point has already unshared mounts and the network.
    run("mount", "-t", "tmpfs", "-o", "mode=0755,size=1m", "none", "/run")
    Path("/run/tailscale").mkdir()
    Path("/run/tailscale/tailscaled.sock").touch()
    public = [addresses(network, 2)[0] for network in LINKS[2][1:]]
    exit_gateway = [addresses(network, 2)[0] for network in LINKS[1][1:]]
    for family, address, gateway in zip(("-4", "-6"), public, exit_gateway):
        run(
            "ip",
            family,
            "route",
            "add",
            "table",
            "52",
            "default",
            "via",
            gateway,
            "dev",
            "tailscale0",
            "onlink",
        )
        run(
            "ip",
            family,
            "rule",
            "add",
            "pref",
            "900",
            "fwmark",
            "0x80000/0xff0000",
            "lookup",
            "main",
        )
        run("ip", family, "rule", "add", "pref", "1000", "to", address, "lookup", "52")
    program = f"""
table inet fixture_exit {{
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "peer1" ip daddr {public[0]} counter comment "exit4"
        iifname "peer1" ip6 daddr {public[1]} counter comment "exit6"
        iifname "peer2" ip daddr {public[0]} counter comment "main4"
        iifname "peer2" ip6 daddr {public[1]} counter comment "main6"
    }}
}}
"""
    subprocess.run([*peer_net, "nft", "-f", "-"], input=program, text=True, check=True)

    def counters():
        output = subprocess.check_output(
            [*peer_net, "nft", "-j", "list", "table", "inet", "fixture_exit"]
        )
        return {
            rule["comment"]: expression["counter"]["packets"]
            for element in json.loads(output)["nftables"]
            if (rule := element.get("rule"))
            for expression in rule["expr"]
            if "counter" in expression
        }

    # The daemon periodically reconciles exit routes and does not need a routing provider API.
    time.sleep(16)
    for address in public:
        check(allowed, address)
        check(allowed, address, DNS_PORT)
        check(blocked, address, expected=False)
        check(blocked, address, DNS_PORT, expected=False)
    skipped = counters()
    assert skipped["exit4"] == skipped["exit6"] == 0, skipped
    assert min(skipped["main4"], skipped["main6"]) > 0, skipped
    for address in public:
        check(PYTHON, address)
        check(PYTHON, address, DNS_PORT)
    ordinary = counters()
    assert min(ordinary["exit4"], ordinary["exit6"]) > 0, ordinary
    assert (
        ordinary["main4"] == skipped["main4"] and ordinary["main6"] == skipped["main6"]
    ), ordinary
    print(
        "PASS first TCP and UDP packets bypass the simulated exit through the correct IPv4 and IPv6 routes"
    )


def verify(driver, path, groups, processes, production):
    def start(arguments, *, group=None, ordinary=False, held=False, environment=None):
        if group:
            arguments = [
                PYTHON,
                SCRIPT,
                "--enter",
                group,
                str(int(ordinary)),
                *arguments,
            ]
        process = subprocess.Popen(
            arguments,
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
        connected = (
            ("172.30.134.0/24", "fd42:134:1::/64")
            if production and index == 2
            else networks
        )
        for commands, device, host in (([], interface, 1), (peer_net, other, 2)):
            run(*commands, "ip", "link", "set", device, "up")
            for network in connected:
                address, address_with_prefix = addresses(network, host)
                nodad = ["nodad"] if ":" in address else []
                run(
                    *commands,
                    "ip",
                    "address",
                    "add",
                    address_with_prefix,
                    "dev",
                    device,
                    *nodad,
                )

        if connected != networks:
            for network, transport in zip(networks, connected):
                destination = addresses(network, 2)[0]
                next_hop = addresses(transport, 2)[0]
                family, prefix = ("-6", 128) if ":" in destination else ("-4", 32)
                run(
                    *peer_net,
                    "ip",
                    family,
                    "address",
                    "add",
                    f"{destination}/{prefix}",
                    "dev",
                    "lo",
                )
                run(
                    "ip",
                    family,
                    "route",
                    "add",
                    f"{destination}/{prefix}",
                    "via",
                    next_hop,
                    "dev",
                    interface,
                )

    for name in ("allowed", "blocked", "management"):
        shutil.copy2(PYTHON, path / name)
    probe_script = path / "probe.py"
    shutil.copyfile(SCRIPT, probe_script)
    probe_script.chmod(0o644)
    peer_hosts = ",".join(
        addresses(network, 2)[0] for _, *networks in LINKS for network in networks
    )
    remote = start(
        [*peer_net, PYTHON, SCRIPT, "--serve", peer_hosts, str(TCP_PORT), str(DNS_PORT)]
    )
    loopback = start(
        [
            path / "allowed",
            SCRIPT,
            "--serve",
            "::1,127.0.0.1",
            str(TCP_PORT),
            str(DNS_PORT),
        ]
    )
    management = start(
        [
            path / "management",
            SCRIPT,
            "--serve",
            "::,0.0.0.0",
            str(SSH_PORT),
            str(SSH_PORT + 1),
        ],
        group=groups["management"],
    )
    if production:
        for index, executable in enumerate(
            (path / "allowed", PYTHON, path / "blocked"), 2
        ):
            ordinary = start(
                [executable, SCRIPT, "--serve", "::,0.0.0.0", str(SSH_PORT + index)]
            )
            ready(ordinary)
    for server in (remote, loopback, management):
        ready(server)

    if production:
        connection = path / "firewall.sock"
        config = path / "host-control.json"
        config.write_text(
            json.dumps(
                {
                    "management": [
                        {"service": groups["management"].name, "port": SSH_PORT}
                    ],
                }
            )
        )
        rules = [
            {"app": str(path / "allowed"), "mode": "allow", "skip_exit": True},
            {"app": str(path / "blocked"), "mode": "block"},
            {"app": str(path / "management"), "mode": "block"},
            {"app": "desktop", "mode": "limit", "sites": list(LINKS[0][1:])},
        ]
        policy = path / "policy.json"
        policy.write_text(json.dumps({"rules": {"apps": rules}, "on": True}))
        queue = start(
            [
                driver,
                "daemon",
                "--rules",
                policy,
                "--state",
                path / "state",
                "--socket",
                connection,
                "--grants",
                path / "grants.json",
                "--host-control",
                config,
                "--confirm-seconds",
                "6",
            ]
        )
    else:
        queue = start(
            [driver, "--ignored", "--nocapture", "address_policy_queue"],
            environment={
                **os.environ,
                "PALLADIUM_V2_FIXTURE": str(path),
            },
        )

    deadline = time.monotonic() + 10
    ready_path = connection if production else path / "ready"
    while not ready_path.exists():
        assert queue.poll() is None, "firewall NFQUEUE consumer exited"
        assert time.monotonic() < deadline, "firewall NFQUEUE consumer did not bind"
        time.sleep(0.05)

    def api(operation, **fields):
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(4)
            stream.connect(str(connection))
            stream.sendall(
                json.dumps({"version": 2, "op": operation, **fields}).encode() + b"\n"
            )
            response = json.load(stream.makefile())
        assert response["ok"], response
        return response["result"]

    def load(phase, *, confirm=True):
        if not production:
            (path / "phase").write_text(phase)
            run("nft", "-f", str(path / f"{phase}.nft"))
            return
        version = int(phase[-1])
        status = api("status")
        if status["policy_version"] == version:
            return
        backup = api("export")
        backup["policy"]["version"] = version
        revision = status["rules_revision"]
        preview = api("validate_replace", expected_revision=revision, backup=backup)
        assert preview["previous_policy_version"] == status["policy_version"]
        assert preview["policy_version"] == version
        decisions = {row["application"]: row for row in preview["application_changes"]}
        blocked = decisions[str(path / "blocked")]
        assert blocked["before"]["private_mode"] == (
            "allow" if version == 2 else "block"
        )
        assert blocked["after"]["private_mode"] == (
            "block" if version == 2 else "allow"
        )
        assert api("status")["policy_version"] == status["policy_version"]
        session = api("open_session")["session"]
        changed = api(
            "replace", session=session, expected_revision=revision, backup=backup
        )
        assert api("status")["saved_policy_version"] == status["policy_version"]
        if confirm:
            api(
                "confirm",
                session=session,
                pending_revision=changed["pending"]["revision"],
            )
            assert api("status")["saved_policy_version"] == version
            exported = json.loads(
                subprocess.check_output(
                    [driver, "export"],
                    env={**os.environ, "PALLADIUM_FIREWALL_SOCKET": str(connection)},
                )
            )
            assert exported["version"] == version
            if version == 2:
                assert exported["policy"]["version"] == 2

    def check(
        executable,
        host,
        port=TCP_PORT,
        expected=True,
        *,
        group="session",
        ordinary=True,
        remote_client=False,
        held=False,
    ):
        command = [executable, probe_script, "--probe", host, str(port), str(int(held))]
        process = start(
            [*peer_net, *command] if remote_client else command,
            group=None if remote_client else groups[group],
            ordinary=ordinary,
            held=held,
        )
        if held:
            ready(process)
            return process
        assert process.wait(timeout=10) == int(not expected), (
            str(executable),
            host,
            port,
            expected,
        )
        return None

    allowed = path / "allowed"
    blocked = path / "blocked"
    peers = [addresses(network, 2)[0] for _, *networks in LINKS for network in networks]
    local = ["127.0.0.1", "::1"]
    manager = [addresses(network, 1)[0] for network in LINKS[0][1:]]

    # Keep conntrack on before the first management connection, independently of
    # Palladium. Activation has to preserve this table and its established state.
    subprocess.run(
        ["nft", "-f", "-"],
        input="""
table inet fixture_tracking {
    chain output {
        type filter hook output priority filter - 1; policy accept;
        ct state established counter
    }
}
""",
        text=True,
        check=True,
    )
    load("v1")
    for index, host in enumerate(peers + local):
        check(blocked, host, expected=index not in (4, 5))
        check(blocked, host, DNS_PORT)
    held_peers = [check(blocked, host, held=True) for host in peers[:4]]
    held_replies = [
        check(PYTHON, host, SSH_PORT, remote_client=True, held=True) for host in manager
    ]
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
    if production:
        for host in manager + [addresses(network, 1)[0] for network in LINKS[1][1:]]:
            for index in range(2, 5):
                check(
                    PYTHON,
                    host,
                    SSH_PORT + index,
                    expected=index != 4,
                    remote_client=True,
                )
        print(
            "PASS ordinary allowed and unmatched inbound listeners work across LAN and VPN"
        )
    check(blocked, peers[0], ordinary=False, expected=False)
    check(blocked, local[1], DNS_PORT, ordinary=False, expected=False)
    for process, status in [(p, 1) for p in held_peers] + [
        (p, 0) for p in held_replies
    ]:
        process.communicate("SEND\n", timeout=10)
        assert process.returncode == status
    print("PASS v2 applies fresh and existing workload verdicts on both IP families")
    print(
        "PASS v2 preserves scoped IPv4 and IPv6 management replies and IPv6 neighbor discovery"
    )

    for index, host in enumerate(peers):
        # A cached desktop identity takes precedence over the blocked executable. The
        # explicit LAN addresses decide in the kernel, even with no queue consumer.
        check(blocked, host, group="desktop", expected=index in (0, 1))
    load("v1")
    for index, host in enumerate(peers + local):
        check(blocked, host, expected=index not in (4, 5))
        check(blocked, host, DNS_PORT)
    print("PASS restoring the v1 transaction restores the legacy decisions")

    if production:
        load("v2", confirm=False)
        check(blocked, peers[0], expected=False)
        time.sleep(6.5)
        assert api("status")["policy_version"] == 1
        check(blocked, peers[0])
        print("PASS the real daemon restores the confirmed legacy policy after timeout")

    load("v2")
    if production:
        verify_exit(peer_net, allowed, blocked, check)
    queue.terminate()
    queue.wait(timeout=10)
    check(allowed, peers[0], expected=False)
    check(blocked, peers[0], group="desktop")
    check(blocked, peers[2], group="desktop", expected=False)
    for host in manager:
        check(PYTHON, host, SSH_PORT, remote_client=True)
    print(
        "PASS queue loss preserves kernel decisions and configured management replies"
    )


def isolated(driver, caller_net, production):
    assert os.readlink("/proc/self/ns/net") != caller_net, (
        "requires a fresh network namespace"
    )
    with tempfile.TemporaryDirectory(prefix="palladium-v2-") as temporary:
        path = Path(temporary)
        path.chmod(0o755)
        processes = []
        parent = Path("/sys/fs/cgroup") / path.name
        parent.mkdir()
        groups = {name: parent / name for name in ("session", "desktop", "management")}
        if production:
            groups["desktop"] = (
                parent / "user@65534.service" / "app.slice" / "app-desktop-1.scope"
            )
            groups["management"] = (
                parent.parent / "system.slice" / f"{path.name}.service"
            )
        try:
            (path / "cgroup").write_text(path.name)
            for group in groups.values():
                group.mkdir(parents=True)
            verify(driver, path, groups, processes, production)
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
            for group in groups.values():
                if group.exists():
                    group.rmdir()
            if production:
                groups["desktop"].parent.rmdir()
                groups["desktop"].parent.parent.rmdir()
            parent.rmdir()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--enter", group, ordinary, *arguments]:
            enter_cgroup(Path(group), bool(int(ordinary)))
            os.execv(arguments[0], arguments)
        case ["--serve", hosts, *ports]:
            serve(hosts.split(","), [int(port) for port in ports])
        case ["--probe", host, port, held]:
            sys.exit(probe(host, int(port), bool(int(held))))
        case ["--peer"]:
            print("READY", flush=True)
            threading.Event().wait()
        case ["--isolated", driver, caller_net, mode]:
            isolated(driver, caller_net, mode == "daemon")
        case [driver] | [driver, "--daemon"]:
            assert os.geteuid() == 0, "run inside a disposable Linux guest as root"
            mode = "daemon" if len(sys.argv) == 3 else "fixture"
            run(
                "unshare",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                PYTHON,
                SCRIPT,
                "--isolated",
                str(Path(driver).resolve()),
                os.readlink("/proc/self/ns/net"),
                mode,
            )
        case _:
            sys.exit("usage: firewall-linux-v2.py <firewall binary> [--daemon]")
