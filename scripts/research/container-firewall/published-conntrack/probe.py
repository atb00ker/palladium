"""Observe one Podman UDP publication using the existing disposable fixture."""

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


LOADERS = {4: "/usr/lib/palladium/pd138-observe-ct", 6: "/usr/lib/palladium/pd138-observe-ct6"}
CLIENT = "10.211.0.2"
SERVICE = 28152
EXTRA = 28151
ENDPOINTS = {4: (CLIENT, "10.211.0.1", socket.AF_INET), 6: ("fdab::2", "fdab::1", socket.AF_INET6)}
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


def workload(container, nonce, pid, family):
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
    [address] = json.loads(host(*enter, "-j", f"-{family}", "addr", "show", "dev", "eth0"))
    if family == 6:
        [service] = [row["local"] for row in address["addr_info"]
                     if row["family"] == "inet6" and row["scope"] == "global"]
    else:
        [service] = [row["local"] for row in address["addr_info"] if row["family"] == "inet"]
    return "/sys/fs/cgroup" + parent, "/sys/fs/cgroup" + cgroup[3:], outer["ifindex"], service


def verify_packets(output, service, counts, allowed, family):
    client = ENDPOINTS[family][0]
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
        (client, source_port, service, SERVICE), (client, source_port, service, SERVICE),
        (service, SERVICE, client, source_port), (service, SERVICE, client, EXTRA),
    ], f"The independent send did not differ from the reverse translated tuple: {packets}")
    forwarded = int(allowed)
    udp = counts[7:10] if family == 6 else counts[2:5]
    require(len(counts) == 14 and udp == [1, forwarded, forwarded],
            f"The independent nftables observation did not match the installed policy: {counts}")
    print(f"Observed translated UDP request on exact host veth with socket cookie {cookies[1]} "
          f"on delivery and both sends, echo port {source_port}, independent port {EXTRA}", flush=True)
    return times, cookies, packets


def as_tuple(row):
    source, source_port, dest, dest_port, family, protocol, direction = row
    return source, int(source_port), dest, int(dest_port), int(family), int(protocol), int(direction)


def verify_conntrack(last, service, peer_port, family, protocol):
    client, published, address_family = ENDPOINTS[family]
    fields = last.split()
    require(len(fields) == 21, "Missing the exact kernel conntrack record")
    error, wrong_zone, read_failed, direction, zone, zone_dir, status = map(int, fields[:7])
    require((error, wrong_zone, read_failed, direction, zone, zone_dir) == (
        0, -errno.ENOENT, 0, REPLY, 0, ZONE_BOTH,
    ), f"Conntrack lookup or zone did not match the observed request: {fields[:7]}")
    require(status & CONFIRMED_DNAT == CONFIRMED_DNAT and not status & SRC_NAT_OR_DYING,
            f"Expected a confirmed destination NAT entry, found status {status:#x}")
    original = as_tuple(fields[7:14])
    reply = as_tuple(fields[14:])
    require(original == (client, peer_port, published, PUBLISHED, address_family, protocol, ORIGINAL)
            and reply == (service, SERVICE, client, peer_port, address_family, protocol, REPLY),
            f"Conntrack did not report the exact original DNAT and reverse translated tuple: {original}, {reply}")
    if protocol == socket.IPPROTO_TCP:
        require(not status & ((1 << 1) | (1 << 2)), "The first SYN already has a reply or assurance")
    if family == 6:
        print(f"IPv6 UDP original {original}, reply {reply}", flush=True)
    print(f"PASS exact kernel DNAT entry in zone 0, reply-direction lookup, zone 1 miss, status {status:#x}", flush=True)


def verify(output, service, counts, allowed=True, *, family=4):
    packets, separator, last = output.rpartition("\nct ")
    require(separator, "Missing the exact kernel conntrack record")
    times, cookies, tuples = verify_packets(packets, service, counts, allowed, family)
    verify_conntrack(last, service, tuples[0][1], family, socket.IPPROTO_UDP)
    return times, cookies, tuples


def observer_path(family, tcp, provenance, request_cookie=False):
    if request_cookie:
        require(provenance and tcp and family == 4, "Request cookies require IPv4 TCP provenance")
        return "/usr/lib/palladium/pd138-observe-request-cookie"
    if provenance:
        require(tcp and family == 4, "Request tracing requires the IPv4 TCP fixture")
        return "/usr/lib/palladium/pd138-observe-provenance"
    if tcp:
        require(family == 4, "The TCP fixture requires IPv4")
        return "/usr/lib/palladium/pd138-observe-tcp"
    return LOADERS[family]


@contextmanager
def observe(fields, check=None, *, family=4, tcp=False, provenance=False, request_cookie=False):
    container, nonce = fields["CONTAINER"], fields["NONCE"]
    pid = int(host("podman", "inspect", "--format", "{{.State.Pid}}", container))
    pidfd = os.pidfd_open(pid)
    try:
        checked = workload(container, nonce, pid, family)
        parent, group, veth, service = checked
        guard = host("bpftool", "-j", "cgroup", "show", parent)
        observer = subprocess.Popen(
            ["sudo", "-n", observer_path(family, tcp, provenance, request_cookie), str(veth), group],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            ready, _, _ = select.select([observer.stdout], [], [], 10)
            require(ready and observer.stdout.readline().strip() == "READY", "Observer attachment failed")

            def finish(counts):
                output, _ = observer.communicate(input="READ\n", timeout=10)
                require(observer.returncode == 0, "Passive observer did not report all events")
                require(not select.select([pidfd], [], [], 0)[0] and workload(container, nonce, pid, family) == checked,
                        "The workload or host veth changed during observation")
                require(host("bpftool", "-j", "cgroup", "show", parent) == guard,
                        "The installed parent guard changed during observation")
                if check is None:
                    verify(output, service, counts, family=family)
                    return None
                return check(output, service, counts)

            yield finish
        finally:
            if observer.poll() is None:
                observer.stdin.close()
                observer.wait(timeout=45)
            observer.stdout.close()
    finally:
        os.close(pidfd)


def guest_fixture(family=4, *, tcp=False, provenance=False, request_cookie=False):
    fixture_path = Path(__file__).resolve().parents[3] / "tests/rootful-published.py"
    fixture = runpy.run_path(str(fixture_path))
    fixture["measure"].check_guest()
    for version in ("-4", "-6"):
        require(not json.loads(command("ip", "-j", version, "route", "show", "table", "all", "default")),
                "Disconnect external networking in the disposable guest")
    if provenance:
        links = [link.resolve(strict=True) for link in Path("/sys/class/net").iterdir()]
        require(links and all(link.parent == Path("/sys/devices/virtual/net") for link in links),
                "Use the isolated guest without a network adapter for request tracing")
    loader = observer_path(family, tcp, provenance, request_cookie)
    for path in (loader, loader + ".bpf.o"):
        info = Path(path).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                f"Expected a protected root-owned test artifact: {path}")
    return fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.add_argument("--family", type=int, choices=(4, 6), default=4)
    args = parser.parse_args()
    fixture = guest_fixture(args.family)
    fixture["trial"]("podman", 0, phases=("first",),
                     observer=lambda fields: observe(fields, family=args.family))
    print("PASS unchanged published fixture and correlated passive kernel observations", flush=True)


if __name__ == "__main__":
    main()
