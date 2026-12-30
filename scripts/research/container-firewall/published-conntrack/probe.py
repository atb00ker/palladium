"""Observe one IPv4 Podman publication using the existing disposable fixture."""

import argparse
import errno
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import socket
import stat
import subprocess


LOADER = "/usr/lib/palladium/pd138-observe-ct"
OBJECT = "/usr/lib/palladium/pd138-observe-ct.bpf.o"
CLIENT = "10.211.0.2"
SERVICE = 28152
EXTRA = 28151
HOST = "10.211.0.1"
PUBLISHED = 28150
ORIGINAL = 0
REPLY = 1
ZONE_BOTH = 3
CONFIRMED_DNAT = (1 << 3) | (1 << 5) | (1 << 8)
SRC_NAT_OR_DYING = (1 << 4) | (1 << 9)


def command(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def host(*args):
    return command("sudo", "-n", *args)


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def workload(container, nonce, pid):
    cgroup, = host("cat", f"/proc/{pid}/cgroup").splitlines()
    parent = f"/palladium{nonce}.slice"
    scope = f"{parent}/libpod-{container}.scope"
    require(cgroup in (f"0::{scope}", f"0::{scope}/container"), "Unexpected rootful workload cgroup")
    [net] = json.loads(host("podman", "network", "inspect", "pd131"))
    enter = ("nsenter", f"--net=/proc/{pid}/ns/net", "--", "/usr/sbin/ip")
    [inner] = json.loads(host(*enter, "-j", "-d", "link", "show", "dev", "eth0"))
    interfaces = json.loads(host("ip", "-j", "-d", "link", "show"))
    [outer] = [row for row in interfaces if row["ifindex"] == inner["link_index"]]
    require(inner["linkinfo"]["info_kind"] == outer["linkinfo"]["info_kind"] == "veth"
            and outer["link_index"] == inner["ifindex"] and outer["master"] == net["network_interface"],
            "The selected link is not the exact host veth for this service")
    [address] = json.loads(host(*enter, "-j", "-4", "addr", "show", "dev", "eth0"))
    [ipv4] = [row["local"] for row in address["addr_info"] if row["family"] == "inet"]
    return "/sys/fs/cgroup" + parent, "/sys/fs/cgroup" + cgroup[3:], outer["ifindex"], ipv4


def verify_packets(output, ipv4, counts, allowed):
    rows = [line.split() for line in output.splitlines()]
    require([int(row[0]) for row in rows] == list(range(4)) and all(int(row[1]) == 1 for row in rows),
            f"Expected one observation per hook and send tuple: {rows}")
    times = [int(row[2]) for row in rows]
    cookies = [int(row[3]) for row in rows]
    packets = [(row[4], int(row[5]), row[6], int(row[7])) for row in rows]
    source_port = packets[0][1]
    require(all(a < b for a, b in zip(times, times[1:])) and cookies[0] == 0
            and cookies[1] > 0 and cookies[1] == cookies[2] == cookies[3],
            f"The receive and send events did not show an ordered common socket: {rows}")
    require(source_port != EXTRA and packets == [
        (CLIENT, source_port, ipv4, SERVICE), (CLIENT, source_port, ipv4, SERVICE),
        (ipv4, SERVICE, CLIENT, source_port), (ipv4, SERVICE, CLIENT, EXTRA),
    ], f"The independent send did not differ from the reverse translated tuple: {packets}")
    forwarded = int(allowed)
    require(len(counts) == 14 and counts[2:5] == [1, forwarded, forwarded],
            f"The independent nftables observation did not match the installed policy: {counts}")
    print(f"Observed translated UDP request on exact host veth with socket cookie {cookies[1]} "
          f"on delivery and both sends, echo port {source_port}, independent port {EXTRA}", flush=True)
    return times, cookies, packets


def as_tuple(row):
    source, source_port, dest, dest_port, family, protocol, direction = row
    return source, int(source_port), dest, int(dest_port), int(family), int(protocol), int(direction)


def verify(output, ipv4, counts, allowed=True):
    packets, separator, last = output.rpartition("\nct ")
    fields = last.split()
    require(separator and len(fields) == 21, "Missing the exact kernel conntrack record")
    times, cookies, tuples = verify_packets(packets, ipv4, counts, allowed)
    peer_port = tuples[0][1]
    error, wrong_zone, read_failed, direction, zone, zone_dir, status = map(int, fields[:7])
    require((error, wrong_zone, read_failed, direction, zone, zone_dir) == (
        0, -errno.ENOENT, 0, REPLY, 0, ZONE_BOTH,
    ), f"Conntrack lookup or zone did not match the observed request: {fields[:7]}")
    require(status & CONFIRMED_DNAT == CONFIRMED_DNAT and not status & SRC_NAT_OR_DYING,
            f"Expected a confirmed destination NAT entry, found status {status:#x}")
    original = as_tuple(fields[7:14])
    reply = as_tuple(fields[14:])
    require(original == (CLIENT, peer_port, HOST, PUBLISHED, socket.AF_INET, socket.IPPROTO_UDP, ORIGINAL)
            and reply == (ipv4, SERVICE, CLIENT, peer_port, socket.AF_INET, socket.IPPROTO_UDP, REPLY),
            f"Conntrack did not report the exact original DNAT and reverse translated tuple: {original}, {reply}")
    print(f"PASS exact kernel DNAT entry in zone 0, reply-direction lookup, zone 1 miss, status {status:#x}", flush=True)
    return times, cookies, tuples


@contextmanager
def observe(fields, check=verify):
    container, nonce = fields["CONTAINER"], fields["NONCE"]
    pid = int(host("podman", "inspect", "--format", "{{.State.Pid}}", container))
    pidfd = os.pidfd_open(pid)
    try:
        checked = workload(container, nonce, pid)
        parent, group, veth, ipv4 = checked
        guard = host("bpftool", "-j", "cgroup", "show", parent)
        observer = subprocess.Popen(
            ["sudo", "-n", LOADER, str(veth), group],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            ready, _, _ = select.select([observer.stdout], [], [], 10)
            require(ready and observer.stdout.readline().strip() == "READY", "Observer attachment failed")

            def finish(counts):
                output, _ = observer.communicate(input="READ\n", timeout=10)
                require(observer.returncode == 0, "Passive observer did not report all events")
                require(not select.select([pidfd], [], [], 0)[0] and workload(container, nonce, pid) == checked,
                        "The workload or host veth changed during observation")
                require(host("bpftool", "-j", "cgroup", "show", parent) == guard,
                        "The installed parent guard changed during observation")
                check(output, ipv4, counts)

            yield finish
        finally:
            if observer.poll() is None:
                observer.stdin.close()
                observer.wait(timeout=45)
            observer.stdout.close()
    finally:
        os.close(pidfd)


def guest_fixture():
    fixture_path = Path(__file__).resolve().parents[3] / "tests/rootful-published.py"
    fixture = runpy.run_path(str(fixture_path))
    fixture["measure"].check_guest()
    for family in ("-4", "-6"):
        require(not json.loads(command("ip", "-j", family, "route", "show", "table", "all", "default")),
                "Disconnect external networking in the disposable guest")
    for path in (LOADER, OBJECT):
        info = Path(path).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                f"Expected a protected root-owned test artifact: {path}")
    return fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.parse_args()
    fixture = guest_fixture()
    fixture["trial"]("podman", 0, phases=("first",), observer=observe)
    print("PASS unchanged published fixture and correlated passive kernel observations", flush=True)


if __name__ == "__main__":
    main()
