"""Serial end-to-end TLS trials for the isolated cookie fixture."""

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
from pathlib import Path
from types import SimpleNamespace

identity = SimpleNamespace(**runpy.run_path("proof.py"))
endpoint = SimpleNamespace(**runpy.run_path("firewall-net.py"))
PORT = identity.PORTS[0]
NAMES = ("alpha.test", "beta.test")
LIMIT = 8192
ROOT = Path("tls-state")


def receive():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT / "cert.pem", ROOT / "key.pem")

    def record_name(channel, name, _context):
        channel.fixture_name = name or "address"

    context.set_servername_callback(record_name)
    server = SimpleNamespace(context=context)
    listeners = [identity.listener(ip, PORT) for ip in identity.HOSTS]
    print("ready", flush=True)
    while True:
        readable, _, _ = select.select(listeners, [], [])
        for listener in readable:
            stream, peer = listener.accept()
            with stream:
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


def client(side, address, name, expected):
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
        if side != "control":
            cut = hello.index(name.encode()) + 2 if name != address else 3
            transport.sendall(hello[:cut])
            print(cut, flush=True)
            assert line(sys.stdin) == "continue"
            hello = hello[cut:]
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
        observed = endpoint.read_tls(channel, incoming, transport)
        assert observed == ((name if name != address else "address") + "\n").encode()


def classify(bound, data, deadline):
    side, address, port = bound
    assert side in ("a", "b") and address in identity.HOSTS and port == PORT
    remaining = deadline - time.monotonic()
    assert remaining > 0 and len(data) <= LIMIT
    result = subprocess.check_output(
        ["./decide", side, address], input=data, timeout=remaining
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


def inspect(stream, child, expected):
    live = identity.live_client(stream)
    bound = identity.attest(stream)
    assert bound is not None
    opened = int(line(child.stdout))
    assert 0 < opened < LIMIT
    deadline = time.monotonic() + 2
    stream.settimeout(2)
    data = stream.recv(opened, socket.MSG_WAITALL)
    assert len(data) == opened and classify(bound, data, deadline) == b"waiting"
    assert identity.snapshot() == expected, "SYN during incomplete hello"
    child.stdin.write("continue\n")
    child.stdin.flush()
    decision = b"waiting"
    while decision == b"waiting":
        stream.settimeout(deadline - time.monotonic())
        chunk = stream.recv(LIMIT - len(data))
        assert chunk
        data += chunk
        decision = classify(bound, data, deadline)
    assert time.monotonic() <= deadline
    assert identity.snapshot() == expected, "SYN before name verdict"
    assert (identity.CG / bound[0]).stat().st_ino == live[1]
    assert identity.live_client(stream) == live
    if decision == b"allow":
        forward(stream, bound, data)
    return bound, decision.decode()


def trial(server, side, index, name, want):
    ip = identity.HOSTS[index]
    expected = identity.snapshot()
    command = [sys.executable, "-I", "-u", __file__, "client", side, ip, name, want]
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as child:
        if server is not None:
            stream, _ = server.accept()
            with stream:
                bound, observed = inspect(stream, child, expected)
                assert bound == (side, ip, PORT) and observed == want
        assert child.wait(10) == 0
    if want == "allow":
        expected[2 * index] += 1
    assert identity.snapshot() == expected
    print(side, ip, name, want, expected)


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


def relay():
    for _ in range(60):
        if (ROOT / "receiver").read_text().startswith("ready"):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("no TLS receiver")
    assert identity.snapshot() == [0] * 4
    for i, ip in enumerate(identity.HOSTS):
        for name in (*NAMES, ip):
            trial(None, "control", i, name, "allow")
        with identity.listener(identity.LOCAL[i], identity.RELAY) as server:
            for j, side in enumerate(("a", "b")):
                trial(server, side, i, NAMES[1 - j], "deny")
                trial(server, side, i, ip, "deny")
                trial(server, side, i, NAMES[j], "allow")
        before = identity.snapshot()
        family = 6 if i else 4
        subprocess.run(
            [
                "bpftool",
                "cgroup",
                "detach",
                identity.CG / "a",
                f"cgroup_inet{family}_connect",
                "pinned",
                f"/sys/fs/bpf/pd139/program/pd139c{family}",
            ],
            check=True,
        )
        subprocess.run(
            [sys.executable, "-I", __file__, "missing", ip], timeout=6, check=True
        )
        assert identity.snapshot() == before
        print("redirect missing, direct TCP denied", ip)
    assert (
        json.loads(
            subprocess.check_output(
                ["bpftool", "-j", "map", "dump", "pinned", identity.MAP]
            )
        )
        == []
    )
    print("PASS dual-stack verified TLS, name decisions and missing redirects")


if __name__ == "__main__":
    assert __debug__ and os.getuid() == 0
    {
        "receiver": receive,
        "relay": relay,
        "client": client,
        "missing": missing_redirect,
    }[sys.argv[1]](*sys.argv[2:])
