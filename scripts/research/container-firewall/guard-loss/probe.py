"""Count independent first-packet outcomes across deliberate single guard losses."""

import errno
import ipaddress
import json
import os
import selectors
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

CGROUP = Path("/sys/fs/cgroup/pd_guard_loss")
PINS = Path("/sys/fs/bpf/pd_guard_loss")
PORT = 28138
ALLOWED = ("192.0.2.222", "2001:db8:138::2")
DENIED = ("192.0.2.223", "2001:db8:138::3")
TRANSPORTS = (socket.SOCK_STREAM, socket.SOCK_DGRAM)
KEY_ZERO = ("0", "0", "0", "0")


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def receiver():
    with selectors.DefaultSelector() as selector:
        for address in (*ALLOWED, *DENIED):
            for socktype in TRANSPORTS:
                sock = socket.socket(family(address), socktype)
                sock.bind((address, PORT))
                if socktype == socket.SOCK_STREAM:
                    sock.listen()
                selector.register(sock, selectors.EVENT_READ, True)
        Path("ready").touch(exist_ok=False)
        while True:
            for key, _ in selector.select():
                sock = key.fileobj
                if sock.type == socket.SOCK_DGRAM:
                    payload, peer = sock.recvfrom(1024)
                    sock.sendto(payload, peer)
                elif key.data:
                    client, _ = sock.accept()
                    selector.register(client, selectors.EVENT_READ, False)
                else:
                    payload = sock.recv(1024)
                    if payload:
                        sock.sendall(payload)
                    else:
                        selector.unregister(sock)
                        sock.close()


def drop():
    (CGROUP / "work/cgroup.procs").write_text(str(os.getpid()))
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    assert os.geteuid() == 65534
    assert (
        int(Path("/proc/self/status").read_text().split("CapEff:")[1].split()[0], 16)
        == 0
    )


def exchange(sock, payload):
    try:
        sock.sendall(payload)
        return sock.recv(len(payload), socket.MSG_WAITALL) == payload
    except OSError as error:
        assert isinstance(error, TimeoutError) or error.errno in (
            errno.EPERM,
            errno.EACCES,
        )
        return False


def sender(allow, deny):
    drop()
    for addresses, expected in ((ALLOWED, allow), (DENIED, deny)):
        for address in addresses:
            for socktype in TRANSPORTS:
                with socket.socket(family(address), socktype) as sock:
                    sock.settimeout(0.65)
                    try:
                        sock.connect((address, PORT))
                    except OSError as error:
                        assert not expected and (
                            isinstance(error, TimeoutError)
                            or error.errno in (errno.EPERM, errno.EACCES)
                        )
                    else:
                        assert exchange(sock, b"ok") == expected, (address, socktype)


def held():
    drop()
    with selectors.DefaultSelector() as selector:
        sockets = []
        for address in ALLOWED:
            for socktype in TRANSPORTS:
                sock = socket.socket(family(address), socktype)
                sock.settimeout(0.65)
                sock.connect((address, PORT))
                assert exchange(sock, b"ok")
                sockets.append(sock)
        print("ready", flush=True)
        assert sys.stdin.readline().strip() == "test"
        for sock in sockets:
            try:
                sock.sendall(b"no")
            except PermissionError:
                assert sock.type == socket.SOCK_DGRAM
            selector.register(sock, selectors.EVENT_READ)
        assert not selector.select(0.55)
        for sock in sockets:
            sock.close()


def output(*args):
    return json.loads(subprocess.check_output(args))


def bpf(*args):
    subprocess.run(["bpftool", *args], check=True)


def populate(which):
    prefixes = PINS / which / "prefixes"
    for address in ALLOWED:
        ip = ipaddress.ip_address(address)
        key = struct.pack("=IB16s3x", 8 + ip.max_prefixlen, ip.version, ip.packed)
        bpf(
            "map",
            "update",
            "pinned",
            prefixes,
            "key",
            "hex",
            *(f"{value:02x}" for value in key),
            "value",
            "1",
        )
    bpf("map", "freeze", "pinned", prefixes)
    assert output("bpftool", "-j", "map", "show", "pinned", prefixes)["frozen"] == 1


def attach(which, present=True):
    program = PINS / which / "program"
    args = (
        "cgroup",
        "attach" if present else "detach",
        CGROUP,
        "egress",
        "pinned",
        program,
    )
    bpf(*args, "multi") if present else bpf(*args)


def verify_attached(*expected):
    hooks = output("bpftool", "-j", "cgroup", "show", CGROUP)
    ids = {
        output("bpftool", "-j", "prog", "show", "pinned", PINS / name / "program")["id"]
        for name in expected
    }
    assert len(ids) == len(expected) == len(hooks or [])
    assert {hook["id"] for hook in hooks or []} == ids
    assert all(
        hook["attach_type"] == "cgroup_inet_egress" and hook["attach_flags"] == "multi"
        for hook in hooks or []
    )


def slot(present):
    args = (
        "map",
        "update" if present else "delete",
        "pinned",
        PINS / "dispatcher/policy_slot",
        "key",
        *KEY_ZERO,
    )
    if present:
        bpf(*args, "value", "pinned", PINS / "routed/program")
    else:
        bpf(*args)


def counts():
    data = output(
        "ip",
        "netns",
        "exec",
        "pd_guard_dst",
        "nft",
        "-j",
        "list",
        "table",
        "inet",
        "pd_guard_loss",
    )
    return [
        step["counter"]["packets"]
        for row in data["nftables"]
        if "rule" in row
        for step in row["rule"]["expr"]
        if "counter" in step
    ]


def phase(name, allow=True, deny=False):
    before = counts()
    subprocess.run(
        [sys.executable, "-I", __file__, "sender", str(int(allow)), str(int(deny))],
        check=True,
        timeout=12,
    )
    delta = [
        current - previous for current, previous in zip(counts(), before, strict=True)
    ]
    assert delta == [int(allow)] * 4 + [int(deny)] * 4, (name, delta)
    print(name, delta)


def run():
    for _ in range(50):
        if Path("ready").exists():
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("The test receiver did not start")
    populate("direct")
    populate("routed")
    phase("unfiltered positive controls", deny=True)
    attach("direct")
    attach("dispatcher")
    slot(True)
    verify_attached("direct", "dispatcher")
    phase("both hooks")
    slot(False)
    verify_attached("direct", "dispatcher")
    phase("empty slot with both hooks", allow=False)
    slot(True)
    attach("dispatcher", False)
    verify_attached("direct")
    phase("dispatcher missing")
    attach("dispatcher")
    attach("direct", False)
    verify_attached("dispatcher")
    phase("direct hook missing")
    with subprocess.Popen(
        [sys.executable, "-I", "-u", __file__, "held"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as child:
        assert child.stdout.readline().strip() == "ready"
        slot(False)
        before = counts()
        child.communicate("test\n", timeout=5)
        assert child.returncode == 0
        assert counts() == before
    phase("empty slot", allow=False)
    slot(True)
    attach("direct")
    verify_attached("direct", "dispatcher")
    phase("both hooks restored")
    print("PASS single attachment loss and empty policy slot")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "run"
    if mode == "sender":
        sender(*(bool(int(value)) for value in sys.argv[2:]))
    else:
        {"receiver": receiver, "held": held, "run": run}[mode]()
