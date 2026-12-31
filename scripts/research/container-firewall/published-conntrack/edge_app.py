"""Measure one published IPv4 TCP path and role-specific outbound flows."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import published
from handshake import verify_handshake
from probe import guest_fixture, host, observe, require, workload

PODMAN = "podman"
NETNS = ("ip", "netns", "exec", "pd131")
SINKS = (published.CLIENTS[0], published.ALTERNATE)
SERVICE = Path(published.__file__).read_text()


@contextmanager
def receiver_counts(prefix, measure, addresses, port, source=None):
    table = "pd138_" + secrets.token_hex(8)
    rules = [
        f"create table inet {table}",
        f"add chain inet {table} input {{ type filter hook input priority -100; }}",
    ]
    match = f"ip saddr {source} " if source else ""
    for address in addresses:
        rules.append(
            f"add rule inet {table} input {match}ip daddr {address} tcp dport {port} "
            "tcp flags & (syn | ack) == syn counter"
        )
    measure.run("sudo", "-n", *prefix, "nft", "-f", "-", data="\n".join(rules) + "\n")

    def snapshot():
        rows = json.loads(host(*prefix, "nft", "-j", "list", "chain", "inet", table, "input"))
        counts = [
            expr["counter"]["packets"]
            for row in rows["nftables"]
            for expr in row.get("rule", {}).get("expr", [])
            if "counter" in expr
        ]
        require(len(counts) == len(addresses), "Missing independent TCP receiver counters")
        return counts

    try:
        yield snapshot
    finally:
        host(*prefix, "nft", "delete", "table", "inet", table)


def logs(fields):
    return host(PODMAN, "logs", fields["CONTAINER"]).splitlines()


def wait_until(read, message):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        value = read()
        if value:
            return value
        time.sleep(0.1)
    raise RuntimeError(message)


def verify_guard(fixture, fields, pid, placement):
    require(workload(fields["CONTAINER"], fields["NONCE"], pid, 4) == placement,
            "The guarded workload or veth changed")
    fixture["measure"].run(*fixture["driver"](fields, "verify"))
    direct = json.loads(host("bpftool", "-j", "cgroup", "show", placement[0]))
    [expected] = [hook["id"] for hook in direct if hook["attach_type"] == "cgroup_inet_egress"]
    hooks = json.loads(host("bpftool", "-j", "cgroup", "show", placement[1], "effective"))
    egress = [hook["id"] for hook in hooks if hook["attach_type"] == "cgroup_inet_egress"]
    require(expected > 0 and egress == [expected], "Expected the exact sole address guard")
    return expected


@contextmanager
def guarded(fixture, profile, address, role, *, mac_address=None):
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    host("systemctl", "start", unit)
    try:
        publication = [
            f"--publish={published.HOSTS[0]}:{published.PORT}:{published.INTERNAL}/tcp"
        ] if role == "edge" else []
        mac_option = [f"--mac-address={mac_address}"] if mac_address is not None else []
        container = host(
            PODMAN, "create", "--pull=never", "--network=pd131", f"--ip={address}",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no",
            f"--cgroup-parent={unit}", *publication, *mac_option,
            fixture["measure"].IMAGE, "python", "-c", SERVICE, role,
        )
        require(re.fullmatch(r"[a-f0-9]{64}", container), "Expected a full fixture container ID")
        fields = {"OWNER": 0, "ENGINE": PODMAN, "NONCE": nonce, "CONTAINER": container,
                  "PUBLISHED_ROLE": profile}
        installed = False
        try:
            fixture["measure"].run(*fixture["driver"](fields, "install"))
            installed = True
            with fixture["GUARD"]["admission"](fields, terse=True) as gate:
                require(gate.poll() is None, "The fixture admission expired")
                host(PODMAN, "start", container)
            wait_until(lambda: "ready" in logs(fields), f"{role} listener never became ready")
            pid = int(host(PODMAN, "inspect", "--format", "{{.State.Pid}}", container))
            require(pid > 1, "Missing workload PID")
            handle = os.pidfd_open(pid)
            try:
                placement = workload(container, nonce, pid, 4)
                require(placement[3] == address, "Fixture address changed")
                expected = verify_guard(fixture, fields, pid, placement)
                yield fields, pid, expected
                require(not select.select([handle], [], [], 0)[0], "The original init exited")
                require(verify_guard(fixture, fields, pid, placement) == expected,
                        "The original address guard changed")
            finally:
                os.close(handle)
        finally:
            host(PODMAN, "rm", "-f", container)
            if installed:
                fixture["measure"].run(*fixture["driver"](fields, "retire"))
    finally:
        host("systemctl", "stop", unit)


def active(fixture, fields, receiver, allowed):
    cookies = set()
    for index, (destination, signal, permit) in enumerate(zip(
        SINKS, ("USR1", "USR2"), allowed, strict=True
    )):
        baseline = receiver()
        before = fixture["hook_stats"](fields["NONCE"])
        host(PODMAN, "kill", f"--signal={signal}", fields["CONTAINER"])
        prefix = f"active {destination} "
        [line] = wait_until(
            lambda: [line for line in logs(fields) if line.startswith(prefix)],
            "Missing the original workload's active TCP attempt",
        )
        raw_cookie, result = line[len(prefix):].split(" ", 1)
        cookie = int(raw_cookie)
        require(cookie > 0 and cookie not in cookies, "The active socket was not distinct")
        cookies.add(cookie)
        received = fixture["measure"].delta(receiver(), baseline)
        dropped, passed = fixture["measure"].delta(fixture["hook_stats"](fields["NONCE"]), before)[:2]
        require(result == ("reply" if permit else "connect timeout"),
                "Unexpected active TCP outcome")
        require((passed > 0, dropped > 0) == (permit, not permit),
                "The installed address guard did not make the expected active decision")
        require(all((count > 0) if permit and i == index else count == 0
                    for i, count in enumerate(received)),
                "Independent active receiver counters did not match the policy")
    return cookies


def exchange_logs(fields, earlier, *, keep_listener=False):
    current = logs(fields)
    require(current[:len(earlier)] == earlier, "Workload logs changed during the exchange")
    listener = [line for line in earlier if keep_listener and line.startswith("listener ")]
    return listener + current[len(earlier):]


def published_exchange(fixture, edge, app, app_pid, cookies, permit, *, request_cookie=False):
    earlier_edge = logs(edge) if request_cookie else []
    earlier_app = logs(app) if request_cookie else []
    with receiver_counts(("nsenter", "-t", str(app_pid), "-n"), fixture["measure"],
                         [published.APP], published.APP_PORT, published.EDGE) as app_counts:
        def finish(output, service, counts):
            edge_logs = exchange_logs(edge, earlier_edge, keep_listener=True)
            lineage = verify_handshake(output, service, counts, edge_logs, permit, provenance=True,
                                       request_cookie=request_cookie)
            listener, = [int(line.split()[1]) for line in edge_logs if line.startswith("listener ")]
            accepted = [int(line.split()[3]) for line in edge_logs if line.startswith("accept ")]
            backend = [line.split()[1:] for line in edge_logs if line.startswith("backend ")]
            app_accepts = [line.split() for line in exchange_logs(app, earlier_app) if line.startswith("accept ")]
            require(not (cookies & {listener, *accepted}), "An active socket was used as the published reply")
            if permit:
                [upstream] = backend
                [receipt] = app_accepts
                upstream_cookie, response = upstream
                require(int(upstream_cookie) > 0 and int(upstream_cookie) not in {listener, *accepted, *cookies}
                        and response == "reply" and receipt[4:7] == [published.APP, str(published.APP_PORT), published.EDGE]
                        and app_counts()[0] > 0, "The request did not reach the separate guarded backend")
            else:
                require(not backend and not app_accepts and app_counts() == [0],
                        "A denied published request reached the backend")
            return lineage

        with fixture["observe"]() as snapshot, observe(edge, check=finish, tcp=True, provenance=True,
                                                       request_cookie=request_cookie) as read:
            before = fixture["hook_stats"](edge["NONCE"])
            reply, client_cookie = json.loads(host(*NETNS, "python3", "-c", SERVICE, "edge-client"))
            require(client_cookie > 0 and reply == ("reply" if permit else "connect timeout"),
                    "Unexpected independent published client result")
            lineage = read(snapshot())
            dropped, passed = fixture["measure"].delta(fixture["hook_stats"](edge["NONCE"]), before)[:2]
            # The permitted exchange also sends to the app through the edge guard.
            verdict = (dropped == 0 and passed > 0) if permit else (dropped > 0 and passed == 0)
            require(verdict, "The edge address guard did not make the expected published decision")
            return (lineage, client_cookie) if request_cookie and permit else lineage


def verify_distinct_lineage(first, second):
    first, first_client = first
    second, second_client = second
    require(first is not None and second is not None, "Missing a verified request lineage")
    require(first_client != second_client, "The two publications reused the same client socket cookie")
    require(first.listener == second.listener and first.client_port != second.client_port
            and first.request != second.request and first.child != second.child,
            "Expected two distinct requests and accepted children on the original listener")
    print("PASS distinct kernel request cookies matched both accepted children on one listener", flush=True)


@contextmanager
def active_receiver(fixture):
    with subprocess.Popen(
        ["sudo", "-n", "timeout", "--kill-after=2", "120", *NETNS,
         "python3", "-c", SERVICE, "active-receiver"],
        stdout=subprocess.PIPE, text=True,
    ) as receiver:
        try:
            readable, _, _ = select.select([receiver.stdout], [], [], 10)
            require(readable and receiver.stdout.readline().strip() == "ready", "Missing active receiver")
            for address in SINKS:
                require(published.tcp_request(address, published.EXTRA)[0] == "reply",
                        "Both independent listeners must be reachable before starting the guarded workloads")
            with receiver_counts(NETNS, fixture["measure"], SINKS, published.EXTRA) as counts:
                yield counts
        finally:
            receiver.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.add_argument("--kernel-request-cookie", action="store_true")
    args = parser.parse_args()
    fixture = guest_fixture(tcp=True, provenance=True, request_cookie=args.kernel_request_cookie)
    require(not host(PODMAN, "ps", "-aq"), "Expected an unused rootful Podman engine")
    with active_receiver(fixture) as counts:
        for permit in (True, False):
            profile = "edge-permit" if permit else "edge-exclude"
            with guarded(fixture, "app", published.APP, "app") as (app, app_pid, app_guard), \
                    guarded(fixture, profile, published.EDGE, "edge") as (edge, _, edge_guard):
                require(edge_guard != app_guard, "Workloads shared a guard program")
                print(f"{profile}: edge guard {edge_guard}, app guard {app_guard}", flush=True)
                edge_cookies = active(fixture, edge, counts, (permit, False))
                app_cookies = active(fixture, app, counts, (False, True))
                require(edge_cookies.isdisjoint(app_cookies), "The workloads shared an active socket")
                cookies = edge_cookies | app_cookies
                first = published_exchange(fixture, edge, app, app_pid, cookies, permit,
                                           request_cookie=args.kernel_request_cookie)
                if args.kernel_request_cookie and permit:
                    second = published_exchange(fixture, edge, app, app_pid, cookies, permit,
                                                request_cookie=True)
                    verify_distinct_lineage(first, second)
    print("PASS separate guarded active TCP flows and exact published edge-to-app observations", flush=True)


if __name__ == "__main__":
    main()
