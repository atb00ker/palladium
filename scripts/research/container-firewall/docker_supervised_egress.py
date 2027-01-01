#!/usr/bin/env python3
"""Verify first egress through the Docker supervisor in an offline QEMU guest."""

import argparse
import errno
import json
import os
import secrets
import socket
import subprocess
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from docker_guard_recovery import (
    ADAPTER, CONFIG, ENV, INVENTORY, PINS, RESTORE, STAGED, check, create, docker, enroll,
    inventory, pinned, preflight, require_offline, run, save, verify_running,
)
from measure import IMAGE
from podman_supervised_start import (
    EGRESS_GATEWAY, EGRESS_PORT, EGRESS_SUBJECT, EGRESS_SUBNET, bridge_program, bridge_receivers, egress_client,
    guard_packet_counts, remaining, verify_bridge_egress,
)
from traffic import client_hello, request as probe

DUAL_SUBNETS = ("172.26.0.0/24", "fdff:26::/64")
DUAL_HOSTS = ("172.26.0.1", "fdff:26::1")
DUAL_SUBJECT = ("172.26.0.2", "fdff:26::2")
DUAL_PEERS = ("172.26.0.80", "fdff:26::80")
DUAL_DESTINATIONS = (DUAL_HOSTS[0], DUAL_PEERS[0], DUAL_HOSTS[1], DUAL_PEERS[1])


@contextmanager
def dual_counts(command, table, addresses):
    run(*command, "create", "table", "inet", table)
    try:
        run(*command, "add", "chain", "inet", table, "input", "{ type filter hook input priority -100; }")
        for family, source, dest in zip(("ip", "ip6"), DUAL_SUBJECT, addresses, strict=True):
            for protocol in ("tcp", "udp"):
                flags = ("tcp", "flags", "&", "(syn | ack)", "==", "syn") if protocol == "tcp" else ()
                run(*command, "add", "rule", "inet", table, "input", family, "saddr", source,
                    family, "daddr", dest, protocol, "dport", str(EGRESS_PORT), *flags, "counter")

        def snapshot():
            chain = json.loads(run(*command, "-j", "list", "chain", "inet", table, "input"))
            counts = tuple(expr["counter"]["packets"] for row in chain["nftables"] if "rule" in row
                           for expr in row["rule"]["expr"] if "counter" in expr)
            check(len(counts) == 4 and all(type(count) is int and count >= 0 for count in counts),
                  "Missing independently counted TCP/UDP receiver packets")
            return counts

        yield snapshot
    finally:
        run(*command, "delete", "table", "inet", table)


@contextmanager
def dual_receivers(nonce):
    start = f"""
deadline = time.monotonic() + 12
while True:
    try:
        with channel(ADDRESSES[-1], socket.SOCK_DGRAM) as readiness:
            readiness.bind((ADDRESSES[-1], 0))
        break
    except OSError as error:
        if error.errno != {errno.EADDRNOTAVAIL} or time.monotonic() >= deadline:
            raise
        time.sleep(.1)
serve({EGRESS_PORT})
"""
    with ExitStack() as resources:
        peer = docker("run", "-d", "--pull=never", "--network=pd131",
                      f"--ip={DUAL_PEERS[0]}", f"--ip6={DUAL_PEERS[1]}",
                      "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no", IMAGE,
                      "python", "-c", bridge_program(DUAL_PEERS, start))
        resources.callback(docker, "rm", "-f", peer)
        pid = docker("inspect", "--format", "{{.State.Pid}}", peer)
        check(pid.isdecimal() and int(pid) > 1, "Missing the fixed receiver namespace")
        listener = resources.enter_context(subprocess.Popen(
            ["/usr/bin/python3", "-B", "-c", bridge_program(DUAL_HOSTS, start)],
            env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        ))
        resources.callback(listener.terminate)
        table = f"pd138_{nonce[:12]}"
        remote = resources.enter_context(dual_counts(["nsenter", "-t", pid, "-n", "nft"], table, DUAL_PEERS))
        local = resources.enter_context(dual_counts(["nft"], table, DUAL_HOSTS))
        deadline = time.monotonic() + 25
        hello = client_hello()
        for dest in DUAL_DESTINATIONS:
            for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                while (reply := probe(dest, protocol, EGRESS_PORT, hello)) != "reply":
                    if listener.poll() is not None or time.monotonic() >= deadline:
                        logs = docker("logs", "--tail=5", peer, timeout=5)
                        raise RuntimeError(f"Receiver readiness failed for {dest} {protocol.name}: {reply}. {logs}")
        yield lambda: (remote(), local())


def check_dual_egress(subject, nonce, receiver_counts, deadline):
    expected = {dest: ["reply", "reply"] if dest in DUAL_HOSTS else ["timeout", 1]
                for dest in DUAL_DESTINATIONS}
    while True:
        output = docker("logs", subject, timeout=min(10, remaining(deadline))).splitlines()
        if output:
            break
        time.sleep(0.05)
    check(len(output) == 1 and json.loads(output[0]) == expected,
          "Unexpected IPv4 or IPv6 TCP/UDP client outcomes")
    denied, allowed = receiver_counts()
    check(denied == (0,) * 4 and all(count > 0 for count in allowed),
          "Peer or gateway observed an unexpected first packet")
    check(all(count > 0 for count in guard_packet_counts(nonce)),
          "The guard must count TCP and UDP drops and allows in both families")


def supervised_egress(dual_stack=False):
    require_offline()
    preflight(True, Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    network, = json.loads(docker("network", "inspect", "pd131"))
    if dual_stack:
        observed_ipam = {(option.get("Subnet"), option.get("Gateway")) for option in network["IPAM"]["Config"]}
        check(network["EnableIPv6"] is True and observed_ipam == set(zip(DUAL_SUBNETS, DUAL_HOSTS, strict=True)),
              "Expected the exact isolated dual-stack bridge")
        command = bridge_program(DUAL_DESTINATIONS, f"client(0, {EGRESS_PORT})\ntime.sleep(140)")
        addresses = {"address": DUAL_SUBJECT[0], "address6": DUAL_SUBJECT[1]}
        sites = list(DUAL_HOSTS)
    else:
        check(any(option["Subnet"] == EGRESS_SUBNET and option["Gateway"] == EGRESS_GATEWAY
                  for option in network["IPAM"]["Config"]), "Expected the isolated fixture bridge subnet")
        command = egress_client()
        addresses = {"address": EGRESS_SUBJECT}
        sites = [EGRESS_GATEWAY]
    os.umask(0o077)
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    RESTORE.mkdir(mode=0o700)

    case = create("python", "-c", command, **addresses)
    subject, nonce = case["id"], case["nonce"]
    save(CONFIG, inventory([case]))
    rows = json.loads(run(INVENTORY))["workloads"]
    receivers = dual_receivers(nonce) if dual_stack else bridge_receivers("pd131", nonce, engine=docker)
    with receivers as receiver_counts:
        peer, = docker("ps", "--quiet", "--no-trunc").splitlines()
        enroll(case, rows, rule={"mode": "limit", "sites": sites})
        group, program = pinned(case)
        before = receiver_counts()
        expected_before = ((0,) * 4, (0,) * 4) if dual_stack else (0, 0)
        check(before == expected_before, "Expected no subject packets before launch")
        counted = guard_packet_counts(nonce)
        check(counted == (0,) * 8, "Expected no initial guard counters")
        request = secrets.token_hex(32)
        check(run(ADAPTER, "supervised-start", request, "initial", subject) == "running",
              "Expected a supervised running subject")
        subject_state, = json.loads(docker("inspect", "--type=container", subject))
        verify_running(subject, subject_state["State"], group, program)
        deadline = time.monotonic() + 25
        if dual_stack:
            check_dual_egress(subject, nonce, receiver_counts, deadline)
        else:
            verify_bridge_egress(subject, nonce, deadline, receiver_counts, before, counted[:2], engine=docker)
        check(pinned(case) == (group, program), "The original Docker guard changed")
        observed = receiver_counts()
        guard_after = guard_packet_counts(nonce)
        check(run(ADAPTER, "supervised-start", request, "initial", subject) == "replayed running",
              "Expected the original launch result on replay")
        replayed, = json.loads(docker("inspect", "--type=container", subject))
        check(replayed["Id"] == subject
              and all(replayed["State"][key] == subject_state["State"][key] for key in ("StartedAt", "Pid"))
              and pinned(case) == (group, program) and receiver_counts() == observed
              and guard_packet_counts(nonce) == guard_after,
              "Replay changed the guarded init, guard or packet outcome")
        check(docker("stop", "--time", "1", subject) == subject and docker("rm", subject) == subject,
              "Expected cleanup of the exact subject")
        run(ADAPTER, "retire", subject)
        check(not (PINS / nonce).exists() and docker("ps", "--quiet", "--no-trunc") == peer,
              "Expected the unrelated peer to remain running after retirement")
    scope = "IPv4 and IPv6 TCP/UDP" if dual_stack else "TCP"
    print(f"PASS Docker supervised first {scope} egress denied the peer and allowed the gateway", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--dual-stack", action="store_true")
    args = parser.parse_args()
    supervised_egress(args.dual_stack)
