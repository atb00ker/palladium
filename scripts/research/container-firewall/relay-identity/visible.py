"""End-to-end TLS trials for the isolated cookie fixture."""

import errno
import json
import os
import runpy
import select
import socket
import ssl
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

identity = SimpleNamespace(**runpy.run_path("proof.py"))
endpoint = SimpleNamespace(**runpy.run_path("firewall-net.py"))
PORT = identity.PORTS[0]
NAMES = ("alpha.test", "beta.test")
MATRIX_HOSTS = (
    "192.0.2.139", "192.0.2.140", "10.139.0.3", "10.139.0.4",
    "2001:db8:139::2", "2001:db8:139::3", "fdab:139::3", "fdab:139::4",
)
PROBE = b"policy fixture\n"
LIMIT = 8192
ROOT = Path("tls-state")


def receive(matrix=""):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT / "cert.pem", ROOT / "key.pem")

    def record_name(channel, name, _context):
        channel.fixture_name = name or "address"

    context.set_servername_callback(record_name)
    server = SimpleNamespace(context=context)
    listeners = [identity.listener(ip, PORT) for ip in (MATRIX_HOSTS if matrix else identity.HOSTS)]
    print("ready", flush=True)
    while True:
        readable, _, _ = select.select(listeners, [], [])
        for listener in readable:
            stream, peer = listener.accept()
            with stream:
                if matrix:
                    stream.settimeout(3)
                    with context.wrap_socket(stream, server_side=True) as channel:
                        assert channel.recv(len(PROBE)) == PROBE
                        channel.sendall(f"{channel.getsockname()[0]} {channel.fixture_name}\n".encode())
                else:
                    endpoint.TlsAnswer(stream, peer, server)


def unprivileged(side):
    if side != "control":
        assert side in ("a", "b")
        (identity.CG / side / "cgroup.procs").write_text(str(os.getpid()))
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    assert os.geteuid() == 65534


def line(pipe):
    assert select.select([pipe], [], [], 8)[0], "fixture synchronization timeout"
    return pipe.readline().strip()


def client(side, address, name, expected, phase, matrix):
    context = ssl.create_default_context(cafile=ROOT / "cert.pem")
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    channel = context.wrap_bio(incoming, outgoing, server_hostname=name)
    unprivileged(side)
    with socket.socket(identity.family(address)) as transport:
        transport.settimeout(8)
        transport.connect((address, PORT))
        transport.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            channel.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = outgoing.read()
        if side != "control" and phase == "name":
            cut = hello.index(name.encode()) + 2 if name != address else 3
            transport.sendall(hello[:cut])
            if matrix == "overlap":
                print(identity.cookie(transport, 57), cut, flush=True)
            else:
                print(cut, flush=True)
            assert line(sys.stdin) == "continue"
            hello = hello[cut:]
        if side != "control" and phase == "address":
            assert line(sys.stdin) == "continue"
        if phase != "address" or expected == "allow":
            transport.sendall(hello)
        if expected == "deny":
            try:
                assert transport.recv(1) == b""
            except ConnectionResetError:
                pass
            return
        assert expected == "allow"
        while True:
            incoming.write(endpoint.read_tcp(transport))
            try:
                channel.do_handshake()
            except ssl.SSLWantReadError:
                transport.sendall(outgoing.read())
            else:
                transport.sendall(outgoing.read())
                break
        if matrix:
            assert channel.write(PROBE) == len(PROBE)
            transport.sendall(outgoing.read())
        sni = name if name != address else "address"
        answer = f"{address} {sni}\n" if matrix else f"{sni}\n"
        assert endpoint.read_tls(channel, incoming, transport) == answer.encode()


def classify(bound, data, deadline, hosts, profile):
    side, address, port = bound
    assert side in ("a", "b") and address in hosts and port == PORT
    remaining = deadline - time.monotonic()
    assert remaining > 0 and len(data) <= LIMIT
    result = subprocess.check_output(
        ["./decide", side, address, *([profile] if profile else [])], input=data, timeout=remaining
    )
    assert result in (b"allow\n", b"deny\n", b"waiting\n")
    return result.strip()


def forward(stream, bound, prefix):
    _, address, port = bound
    with socket.socket(identity.family(address)) as upstream:
        upstream.settimeout(5)
        upstream.connect((address, port))
        upstream.sendall(prefix)
        stream.settimeout(5)
        # Relay opaque bytes in both directions until the fixture endpoint closes.
        stop = time.monotonic() + 8
        while True:
            left = stop - time.monotonic()
            assert left > 0
            ready, _, _ = select.select([stream, upstream], [], [], left)
            assert ready
            for sender in ready:
                chunk = sender.recv(16384)
                if not chunk:
                    return
                (stream if sender is upstream else upstream).sendall(chunk)


def hold_hello(stream, bound, opened, deadline, hosts, profile):
    assert 0 < opened < LIMIT
    stream.settimeout(deadline - time.monotonic())
    data = stream.recv(opened, socket.MSG_WAITALL)
    assert len(data) == opened and classify(bound, data, deadline, hosts, profile) == b"waiting"
    return data


def finish_hello(stream, child, bound, data, deadline, hosts, profile):
    child.stdin.write("continue\n")
    child.stdin.flush()
    decision = b"waiting"
    while decision == b"waiting":
        stream.settimeout(deadline - time.monotonic())
        chunk = stream.recv(LIMIT - len(data))
        assert chunk
        data += chunk
        decision = classify(bound, data, deadline, hosts, profile)
    return data, decision


def verify_live(stream, bound, live):
    assert (identity.CG / bound[0]).stat().st_ino == live[1]
    assert identity.live_client(stream) == live


def inspect(stream, child, expected, hosts, profile, phase, want):
    live = identity.live_client(stream)
    bound = identity.attest(stream)
    assert bound is not None
    data = b""
    if phase == "name":
        opened = int(line(child.stdout))
        deadline = time.monotonic() + 2
        data = hold_hello(stream, bound, opened, deadline, hosts, profile)
        assert identity.snapshot(hosts) == expected, "SYN during incomplete hello"
        data, decision = finish_hello(stream, child, bound, data, deadline, hosts, profile)
    else:
        assert phase == "address"
        deadline = time.monotonic() + 2
        decision = classify(bound, b"", deadline, hosts, profile)
    assert decision == want.encode(), "Unexpected verdict for the attested flow"
    assert time.monotonic() <= deadline
    assert identity.snapshot(hosts) == expected, "SYN before policy verdict"
    verify_live(stream, bound, live)
    if phase == "address":
        child.stdin.write("continue\n")
        child.stdin.flush()
    if decision == b"allow":
        forward(stream, bound, data)
    return bound, decision.decode()


def trial(server, side, index, name, want, *, hosts=identity.HOSTS, profile=None, phase="name"):
    ip = hosts[index]
    expected = identity.snapshot(hosts)
    matrix = "matrix" if hosts == MATRIX_HOSTS else ""
    command = [sys.executable, "-I", "-u", __file__, "client", side, ip, name, want, phase, matrix]
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as child:
        if server is not None:
            stream, _ = server.accept()
            with stream:
                bound, observed = inspect(stream, child, expected, hosts, profile, phase, want)
                assert bound == (side, ip, PORT) and observed == want
        assert child.wait(10) == 0
    if want == "allow":
        expected[2 * index] += 1
    assert identity.snapshot(hosts) == expected
    print(side, ip, name, want, profile or "names", phase, expected)


def missing_redirect(address):
    unprivileged("a")
    with socket.socket(identity.family(address)) as sock:
        sock.settimeout(0.65)
        try:
            sock.connect((address, PORT))
        except OSError as error:
            assert isinstance(error, TimeoutError) or error.errno in (
                errno.EPERM,
                errno.EACCES,
            )
            return
        raise AssertionError("ungated connection")


def check_missing_redirect(ip, hosts):
    before = identity.snapshot(hosts)
    family = 6 if identity.family(ip) == socket.AF_INET6 else 4
    subprocess.run(
        [
            "bpftool", "cgroup", "detach", identity.CG / "a",
            f"cgroup_inet{family}_connect", "pinned", f"/sys/fs/bpf/pd139/program/pd139c{family}",
        ],
        check=True,
    )
    subprocess.run([sys.executable, "-I", __file__, "missing", ip], timeout=6, check=True)
    assert identity.snapshot(hosts) == before
    print("redirect missing, direct TCP denied", ip)


def name_trials():
    assert identity.snapshot() == [0] * 4
    for i, ip in enumerate(identity.HOSTS):
        for name in (*NAMES, ip):
            trial(None, "control", i, name, "allow")
        with identity.listener(identity.LOCAL[i], identity.RELAY) as server:
            for j, side in enumerate(("a", "b")):
                trial(server, side, i, NAMES[1 - j], "deny")
                trial(server, side, i, ip, "deny")
                trial(server, side, i, NAMES[j], "allow")
        check_missing_redirect(ip, identity.HOSTS)


def matrix_trials():
    assert identity.snapshot(MATRIX_HOSTS) == [0] * (2 * len(MATRIX_HOSTS))
    for family, loop in enumerate(identity.LOCAL):
        start = 4 * family
        for i in range(start, start + 4):
            trial(None, "control", i, MATRIX_HOSTS[i], "allow", hosts=MATRIX_HOSTS)
        with identity.listener(loop, identity.RELAY) as server:
            for i in (start, start + 2):
                for side, want in (("a", "allow"), ("b", "deny")):
                    for name in ("wrong.test", MATRIX_HOSTS[i]):
                        trial(server, side, i, name, want, hosts=MATRIX_HOSTS, profile="precedence", phase="address")
            for i in (start + 1, start + 3):
                for side, listed, unmatched in (("a", "allow", "deny"), ("b", "deny", "allow")):
                    for name, want in (("alpha.test", listed), ("wrong.test", unmatched), (MATRIX_HOSTS[i], unmatched)):
                        trial(server, side, i, name, want, hosts=MATRIX_HOSTS, profile="precedence")
            i = start + 2 * family
            for side, want in (("a", "allow"), ("b", "deny")):
                trial(server, side, i, MATRIX_HOSTS[i], want, hosts=MATRIX_HOSTS, profile="modes", phase="address")
            for i in (start + 1, start + 3):
                for side, want in (("a", "deny"), ("b", "allow")):
                    trial(server, side, i, "alpha.test", want, hosts=MATRIX_HOSTS,
                          profile="addresses", phase="address")
        check_missing_redirect(MATRIX_HOSTS[start], MATRIX_HOSTS)
    assert identity.snapshot(MATRIX_HOSTS) == [4, 0, 5, 0, 3, 0, 5, 0, 3, 0, 5, 0, 4, 0, 5, 0]


def attest_pair(streams, children, address):
    # Each client independently reports its cookie for comparison. Only the
    # kernel binding selects the workload, destination and client control pipe.
    reports = {side: tuple(map(int, line(child.stdout).split())) for side, child in children.items()}
    assert len({stream.getpeername() for stream in streams}) == 2
    assert len({identity.cookie(stream, 71) for stream in streams}) == 1
    flows = {}
    for stream in reversed(streams):
        live = identity.live_client(stream)
        bound = identity.attest(stream)
        assert bound is not None and bound[1:] == (address, PORT)
        side = bound[0]
        cookie, opened = reports[side]
        assert side not in flows and live[0] == cookie
        flows[side] = SimpleNamespace(
            stream=stream, child=children[side], live=live, bound=bound, opened=opened
        )
    assert flows.keys() == {"a", "b"}
    assert flows["a"].live[0] != flows["b"].live[0]
    assert flows["a"].live[1] != flows["b"].live[1]
    return flows


def inspect_pair(flows, expected, verdicts):
    deadline = time.monotonic() + 2
    for flow in flows.values():
        flow.data = hold_hello(flow.stream, flow.bound, flow.opened, deadline, MATRIX_HOSTS, "precedence")
    assert identity.snapshot(MATRIX_HOSTS) == expected, "SYN during two incomplete hellos"
    decisions = {}
    for side in ("a", "b"):
        flow = flows[side]
        flow.data, decision = finish_hello(
            flow.stream, flow.child, flow.bound, flow.data, deadline, MATRIX_HOSTS, "precedence"
        )
        assert decision == verdicts[side].encode()
        assert time.monotonic() <= deadline
        decisions[decision] = flow
    assert identity.snapshot(MATRIX_HOSTS) == expected, "SYN before both verdicts"
    denied, allowed = decisions[b"deny"], decisions[b"allow"]
    verify_live(denied.stream, denied.bound, denied.live)
    verify_live(allowed.stream, allowed.bound, allowed.live)
    denied.stream.close()
    assert denied.child.wait(5) == 0
    assert identity.snapshot(MATRIX_HOSTS) == expected, "SYN after refusal"
    verify_live(allowed.stream, allowed.bound, allowed.live)
    forward(allowed.stream, allowed.bound, allowed.data)
    assert allowed.child.wait(5) == 0


def overlap_trial(server, index, name, permitted):
    address = MATRIX_HOSTS[index]
    expected = identity.snapshot(MATRIX_HOSTS)
    verdicts = {side: "allow" if side == permitted else "deny" for side in ("a", "b")}
    with ExitStack() as stack:
        children = {}
        for side, want in verdicts.items():
            command = [sys.executable, "-I", "-u", __file__, "client", side, address, name, want, "name", "overlap"]
            child = stack.enter_context(subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
            ))
            stack.callback(child.kill)
            children[side] = child
        streams = [stack.enter_context(server.accept()[0]) for _ in range(2)]
        flows = attest_pair(streams, children, address)
        inspect_pair(flows, expected, verdicts)
    expected[2 * index] += 1
    assert identity.snapshot(MATRIX_HOSTS) == expected
    print("overlap", address, name, verdicts, expected)


def overlap_trials():
    assert identity.snapshot(MATRIX_HOSTS) == [0] * (2 * len(MATRIX_HOSTS))
    for index, loop in zip((1, 5), identity.LOCAL, strict=True):
        for name in ("alpha.test", "wrong.test"):
            trial(None, "control", index, name, "allow", hosts=MATRIX_HOSTS)
        with identity.listener(loop, identity.RELAY) as server:
            overlap_trial(server, index, "alpha.test", "a")
            overlap_trial(server, index, "wrong.test", "b")
        check_missing_redirect(MATRIX_HOSTS[index], MATRIX_HOSTS)
    assert identity.snapshot(MATRIX_HOSTS) == [0, 0, 4, 0, 0, 0, 0, 0] * 2


def relay(matrix=""):
    for _ in range(60):
        if (ROOT / "receiver").read_text().startswith("ready"):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("no TLS receiver")
    if matrix == "overlap":
        overlap_trials()
    elif matrix:
        matrix_trials()
    else:
        name_trials()
    assert (
        json.loads(
            subprocess.check_output(
                ["bpftool", "-j", "map", "dump", "pinned", identity.MAP]
            )
        )
        == []
    )
    if matrix == "overlap":
        print("PASS dual-stack overlapping TLS clients with opposite V2 name decisions")
    elif matrix:
        print("PASS dual-stack V2 address precedence, visible names and authenticated destination data")
    else:
        print("PASS dual-stack verified TLS, name decisions and missing redirects")


if __name__ == "__main__":
    assert __debug__ and os.getuid() == 0
    {
        "receiver": receive,
        "relay": relay,
        "client": client,
        "missing": missing_redirect,
    }[sys.argv[1]](*sys.argv[2:])
