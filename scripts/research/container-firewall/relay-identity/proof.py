"""One-destination, one-namespace local cookie proof in a disposable guest."""

import json
import os
import selectors
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

HOSTS = ["192.0.2.139", "2001:db8:139::2"]
LOCAL = ["127.0.0.1", "::1"]
PORTS = [28140, 28141]
RELAY = 28139
MAP = "/sys/fs/bpf/pd139/maps/requested"
CG = Path("/sys/fs/cgroup/pd139")


def family(ip):
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


def listener(ip, port):
    s = socket.socket(family(ip))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if s.family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((ip, port))
    s.listen(5)
    s.settimeout(8)
    return s


def receiver():
    sel = selectors.DefaultSelector()
    for ip in HOSTS:
        for port in PORTS:
            sel.register(listener(ip, port), selectors.EVENT_READ)
    print("ready")
    while True:
        for key, _ in sel.select(10):
            stream, _ = key.fileobj.accept()
            with stream:
                stream.settimeout(3)
                assert stream.recv(2, socket.MSG_WAITALL) == b"ok"
                print("delivered", stream.getsockname()[:2])
                stream.sendall(b"ok")


def snapshot(hosts=HOSTS):
    data = json.loads(
        subprocess.check_output(
            [
                "ip",
                "netns",
                "exec",
                "pd139dst",
                "nft",
                "-j",
                "list",
                "table",
                "inet",
                "pd139",
            ]
        )
    )
    counters = {}
    for item in data["nftables"]:
        if "rule" not in item:
            continue
        expressions = item["rule"]["expr"]
        matches = {match["left"]["payload"]["field"]: match["right"]
                   for expression in expressions if (match := expression.get("match"))
                   and "payload" in match["left"]}
        key = matches["daddr"], matches["dport"]
        packets, = [expression["counter"]["packets"] for expression in expressions if "counter" in expression]
        assert key not in counters
        counters[key] = packets
    keys = [(ip, port) for ip in hosts for port in PORTS]
    assert counters.keys() == set(keys)
    return [counters[key] for key in keys]


def cookie(stream, kind):
    return struct.unpack("=Q", stream.getsockopt(socket.SOL_SOCKET, kind, 8))[0]


def live_client(stream):
    # SOCK_DIAG_BY_FAMILY query for this established socket only, no enumeration.
    client, server = stream.getpeername()[:2], stream.getsockname()[:2]
    assert client[0] == server[0] and server[1] == RELAY
    sockid = struct.pack(
        "!HH16s16s",
        client[1],
        server[1],
        socket.inet_pton(stream.family, client[0]),
        socket.inet_pton(stream.family, server[0]),
    )
    req = (
        struct.pack("=BBBBI", stream.family, socket.IPPROTO_TCP, 0, 0, 2)
        + sockid
        + struct.pack("=III", 0, 0xFFFFFFFF, 0xFFFFFFFF)
    )
    packet = struct.pack("=IHHII", 16 + len(req), 20, 1, 1, 0) + req
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as diag:
        diag.settimeout(2)
        diag.sendto(packet, (0, 0))
        result, from_addr = diag.recvfrom(2048)
        assert from_addr[0] == 0
    size, kind, _flags, seq, _pid = struct.unpack_from("=IHHII", result)
    assert kind == 20 and seq == 1 and size == len(result), (kind, result.hex())
    data = result[16:]
    assert data[0] == stream.family and data[1] == 1 and data[4:40] == sockid
    key = struct.unpack_from("=Q", data, 44)[0]
    owner = struct.unpack_from("=I", data, 64)[0]
    fields = {}
    i = 72
    while i < len(data):
        length, attr = struct.unpack_from("=HH", data, i)
        assert 4 <= length <= len(data) - i
        fields[attr] = data[i + 4 : i + length]
        i += (length + 3) & ~3
    assert 21 in fields, fields
    cgroup = struct.unpack("=Q", fields[21])[0]
    assert stream.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1) == b"\x01"
    return key, cgroup, owner


def attest(stream):
    diag = live_client(stream)
    key, cgroup, uid = diag
    assert uid == 65534 and key and key != cookie(stream, 57)
    args = ["pinned", MAP, "key", *map(str, struct.pack("=Q", key))]
    info = subprocess.run(
        ["bpftool", "-j", "map", "lookup", *args],
        check=False,
        capture_output=True,
        text=True,
    )
    if info.returncode:
        assert info.stdout.strip() == "null" and not info.stderr.strip()
        print(f"no kernel mapping for client cookie={key}")
        return None
    record = json.loads(info.stdout)
    origin = bytes(int(x, 16) for x in record["value"])
    subsystem, netns, at, af, port, raw = struct.unpack("=QQQII16s", origin)
    assert subsystem == cgroup and af == stream.family
    assert netns == cookie(stream, 71) and 0 <= time.monotonic_ns() - at < 5_000_000_000
    addr = socket.inet_ntop(af, raw[:4] if af == socket.AF_INET else raw)
    groups = {(CG / side).stat().st_ino: side for side in ("a", "b")}
    side = groups[cgroup]
    subprocess.run(["bpftool", "map", "delete", *args], check=True)
    assert live_client(stream) == diag
    print(
        f"verified {side} cgroup={cgroup} uid={uid} netns={netns} client_cookie={key} accepted_cookie={cookie(stream, 57)} original=[{addr}]:{port}"
    )
    return side, addr, port


def upstream(ip, port, payload=b"ok"):
    assert ip in HOSTS and port in PORTS
    with socket.socket(family(ip)) as client:
        client.settimeout(3)
        client.connect((ip, port))
        client.sendall(payload)
        echo = client.recv(2, socket.MSG_WAITALL)
        assert echo == payload
        return echo


CLIENT = """
import socket, sys, errno
ip, port, want = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET) as stream:
    stream.settimeout(10)
    try:
        stream.connect((ip,int(port)))
    except OSError as err:
        assert want == 'ep' and err.errno == errno.EPERM, err
    else:
        stream.sendall(b"ok")
        response=stream.recv(2,socket.MSG_WAITALL)
        assert response == want.encode(), response
"""


def workload(side, ip, port, want):
    return subprocess.Popen(
        [sys.executable, "-I", "proof.py", "client", side or "", ip, str(port), want]
    )


def launch(side, ip, port, want):
    if side:
        assert side in ("a", "b")
        (CG / side / "cgroup.procs").write_text(str(os.getpid()))
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    os.execv(sys.executable, [sys.executable, "-I", "-c", CLIENT, ip, port, want])


def relay():
    for _ in range(50):
        if Path("sink.log").read_text().startswith("ready"):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("no receiver")
    assert snapshot() == [0] * 4
    for i, ip in enumerate(HOSTS):
        loop = LOCAL[i]
        with listener(loop, RELAY) as server:
            for j, port in enumerate(PORTS):
                expected = snapshot()
                upstream(ip, port)
                expected[2 * i + j] += 1
                assert snapshot() == expected
                print("independent control", ip, port, expected)
            expected = snapshot()
            assert workload("a", loop, RELAY, "ep").wait(8) == 0
            assert snapshot() == expected
            print("guarded direct listener connect refused")
            for side, j in [(None, None), ("a", 1), ("b", 0), ("a", 0), ("b", 1)]:
                expected = snapshot()
                allowed = (side, j) in [("a", 0), ("b", 1)]
                addr, port = (ip, PORTS[j]) if side else (loop, RELAY)
                process = workload(side, addr, port, "ok" if allowed else "no")
                stream, _ = server.accept()
                with stream:
                    bound = attest(stream)
                    observed = snapshot()
                    assert observed == expected, "SYN at origin before verification"
                    print("SYN counters before decision", observed)
                    assert bound == ((side, ip, port) if side else None)
                    permit = bool(
                        bound
                        and bound[1] in HOSTS
                        and {"a": 28140, "b": 28141}[bound[0]] == bound[2]
                    )
                    assert permit == allowed
                    stream.settimeout(3)
                    payload = stream.recv(2, socket.MSG_WAITALL)
                    assert payload == b"ok"
                    if permit:
                        result = upstream(*bound[1:], payload)
                        expected[2 * i + j] += 1
                    else:
                        result = b"no"
                    stream.sendall(result)
                assert process.wait(8) == 0
                assert snapshot() == expected
                print("authorized" if permit else "refused", side, addr, port, expected)
    assert (
        json.loads(
            subprocess.check_output(["bpftool", "-j", "map", "dump", "pinned", MAP])
        )
        == []
    )
    print("PASS two families, two workload cgroups, controls, refusals and empty map")


if __name__ == "__main__":
    assert __debug__ and os.getuid() == 0
    if sys.argv[1] == "client":
        launch(*sys.argv[2:])
    elif sys.argv[1] == "receiver":
        receiver()
    else:
        relay()
