"""Measure one kernel-proven published reply on a disposable rootful Podman bridge."""

import argparse
from contextlib import contextmanager, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess

from edge_app import (
    NETNS, PODMAN, SERVICE, active, active_receiver, guarded, logs, published,
    published_exchange, receiver_counts, wait_until,
)
from handshake import verify_handshake
from probe import guest_fixture, host, require, workload

LOADER = "/usr/lib/palladium/pd138-reply-trial"
# Keep the bridge's neighbor entry valid when the trial replaces the baseline edge.
EDGE_MAC = "02:50:44:13:80:01"
PORTS = {f"{published.INTERNAL}/tcp": [{"HostIp": published.HOSTS[0],
                                        "HostPort": str(published.PORT)}]}

CLIENT_RESULTS = {
    "reply": "reply",
    "connect timeout": "connect-timeout",
    "response timeout": "response-timeout",
    "unexpected": "unexpected-reply",
}
MAX_U64 = (1 << 64) - 1


def loader_line(loader):
    ready, _, _ = select.select([loader.stdout], [], [], 10)
    require(ready and loader.poll() is None, "Reply trial loader did not respond")
    return loader.stdout.readline().strip()


def peer_link():
    [outer] = json.loads(host("ip", "-j", "-d", "link", "show", "dev", "pdroute"))
    [inner] = json.loads(host(*NETNS, "ip", "-j", "-d", "link", "show", "dev", "pdsink"))
    require(outer["linkinfo"]["info_kind"] == inner["linkinfo"]["info_kind"] == "veth"
            and outer["link_index"] == inner["ifindex"] and inner["link_index"] == outer["ifindex"],
            "Expected the original guest receiver veth")
    [link] = json.loads(host("ip", "-j", "-4", "addr", "show", "dev", "pdroute"))
    require(published.HOSTS[0] in {row["local"] for row in link["addr_info"]},
            "The exact publication address is missing from the test link")
    return outer["ifindex"]


def link_json(*args):
    output = subprocess.check_output(("sudo", "-n", *args), text=True, timeout=3,
                                     stderr=subprocess.DEVNULL)
    return json.loads(output)


def link_sample(pid, veth=None):
    try:
        [link] = link_json("nsenter", f"--net=/proc/{pid}/ns/net", "--", "/usr/sbin/ip",
                           "-j", "-d", "-s", "-s", "link", "show", "dev", "eth0")
        mac = link["address"].lower()
        if (link["ifname"] != "eth0" or link["linkinfo"]["info_kind"] != "veth"
                or (veth is not None and link["link_index"] != veth)
                or re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) is None):
            return None
        rx = link.get("stats64", {}).get("rx")
        if not isinstance(rx, dict):
            return mac, None, False
        otherhost = rx.get("otherhost")
        if otherhost is not None and (type(otherhost) is not int or not 0 <= otherhost <= MAX_U64):
            return mac, None, False
        return mac, otherhost, True
    except (ValueError, TypeError, AttributeError, LookupError, subprocess.SubprocessError, OSError):
        return None


def require_edge_link(sample):
    require(sample is not None and sample[0] == EDGE_MAC, "The pinned edge link lacks the expected fixture MAC")
    return sample


def bridge_name():
    try:
        [network] = link_json(PODMAN, "network", "inspect", "pd131")
        name = network["network_interface"]
        if network["name"] == "pd131" and network["driver"] == "bridge" and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name):
            return name
    except (ValueError, TypeError, LookupError, subprocess.SubprocessError, OSError):
        pass
    return None


def neighbor_state(bridge, current, prior):
    if bridge is None or current is None:
        return "unavailable"
    try:
        rows = link_json("ip", "-j", "-4", "neigh", "show", "to", published.EDGE, "dev", bridge)
        if rows == []:
            return "absent"
        [row] = rows
        if row["dst"] != published.EDGE or row.get("dev", bridge) != bridge:
            return "unavailable"
        mac = row.get("lladdr")
        if mac is None:
            return "unresolved"
        mac = mac.lower()
        if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) is None:
            return "unavailable"
        if mac == current[0]:
            return "current"
        if prior is not None and mac == prior[0]:
            return "prior"
        return "other"
    except (ValueError, TypeError, AttributeError, LookupError, subprocess.SubprocessError, OSError):
        return "unavailable"


def otherhost_state(before, after):
    if before is None or after is None or before[0] != after[0] or not (before[2] and after[2]):
        return "unavailable"
    first, last = before[1], after[1]
    # iproute2 omits the zero field. Require a reported sample before interpreting absence.
    if first is None and last is None:
        return "unavailable"
    first, last = first or 0, last or 0
    if last < first:
        return "unavailable"
    return "increased" if last > first else "unchanged"


def placement(fixture, edge, pid, guard):
    [container] = json.loads(host(PODMAN, "inspect", "--type=container", edge["CONTAINER"]))
    state = container["State"]
    require(container["Id"] == edge["CONTAINER"] and state["Pid"] == pid and state["Running"] is True
            and state["Status"] == "running" and container["Image"].removeprefix("sha256:") == fixture["measure"].IMAGE
            and container["HostConfig"]["PortBindings"] == PORTS
            and set(container["NetworkSettings"]["Networks"]) == {"pd131"},
            "The exact Podman instance or single publication changed")
    parent, group, veth, address = workload(edge["CONTAINER"], edge["NONCE"], pid, 4)
    require(address == published.EDGE, "Unexpected translated service address")
    hooks = json.loads(host("bpftool", "-j", "cgroup", "show", group, "effective"))
    require([rule["id"] for rule in hooks if rule["attach_type"] == "cgroup_inet_egress"] == [guard],
            "Expected the sole published reply guard")
    return parent, group, veth, peer_link()


@contextmanager
def trial_edge(fixture):
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    parent = f"/sys/fs/cgroup/{unit}"
    host("systemctl", "start", unit)
    try:
        container = host(
            PODMAN, "create", "--pull=never", "--network=pd131", f"--ip={published.EDGE}",
            f"--mac-address={EDGE_MAC}",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no",
            f"--cgroup-parent={unit}",
            f"--publish={published.HOSTS[0]}:{published.PORT}:{published.INTERNAL}/tcp",
            fixture["measure"].IMAGE, "python", "-c", SERVICE, "edge-reply",
        )
        require(re.fullmatch(r"[a-f0-9]{64}", container), "Missing the exact edge fixture ID")
        try:
            with subprocess.Popen(["sudo", "-n", LOADER, parent], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True) as loader:
                status, raw_id = loader_line(loader).split()
                guard = int(raw_id)
                require(status == "GUARDED" and guard > 0, "The empty parent was not guarded")
                host(PODMAN, "start", container)
                edge = {"CONTAINER": container, "NONCE": nonce}
                wait_until(lambda: "ready" in logs(edge), "Missing trial edge listener")
                pid = int(host(PODMAN, "inspect", "--format", "{{.State.Pid}}", container))
                require(pid > 1, "Missing original trial edge PID")
                handle = os.pidfd_open(pid)
                try:
                    bound = placement(fixture, edge, pid, guard)

                    def read_link():
                        if select.select([handle], [], [], 0)[0]:
                            return None
                        sample = link_sample(pid, bound[2])
                        return None if select.select([handle], [], [], 0)[0] else sample

                    require_edge_link(read_link())
                    yield edge, loader, guard, bound, read_link
                    require(not select.select([handle], [], [], 0)[0] and placement(fixture, edge, pid, guard) == bound,
                            "The exact original edge, attachment or publication changed")
                    require_edge_link(read_link())
                finally:
                    os.close(handle)
        finally:
            host(PODMAN, "rm", "-f", container)
    finally:
        host("systemctl", "stop", unit)


def reply_client_result():
    try:
        result, cookie = json.loads(host(*NETNS, "python3", "-c", SERVICE, "edge-client-reply"))
    except (ValueError, TypeError, subprocess.SubprocessError, OSError):
        return "client-error"
    if not isinstance(result, str) or type(cookie) is not int or not 0 < cookie <= MAX_U64:
        return "client-error"
    return CLIENT_RESULTS.get(result, "client-error")


def reply_status(line):
    match = re.fullmatch(r"trial-status ([0-9a-f]{3})" + r" ([0-9]{1,20})" * 4, line)
    if match is None:
        return None
    phases = int(match[1], 16)
    counters = tuple(map(int, match.groups()[1:]))
    if phases > 0x1ff or any(count > MAX_U64 for count in counters):
        return None
    return phases, *counters


def unverified_reply(client, status, link_status):
    before, after, otherhost = link_status
    link = f"neighbor_before={before}, neighbor_after={after}, otherhost_rx={otherhost}"
    if status is None:
        return RuntimeError(f"Unverified published reply (client={client}, evidence=unavailable, {link})")
    phases, dropped, passed, host, received = status
    return RuntimeError(f"Unverified published reply (client={client}, phases={phases:03x}, "
                        f"ordinary_tcp4_drops={dropped}, ordinary_tcp4_passes={passed}, "
                        f"host_observations={host}, receiving_socket_observations={received}, {link})")


def measured_reply(fixture, edge, loader, bound, app, app_pid, outside_counts, *,
                   app_cookies, bridge, prior_link, read_link):
    _, group, veth, ingress = bound
    before = outside_counts()
    with receiver_counts(("nsenter", "-t", str(app_pid), "-n"), fixture["measure"],
                         [published.APP], published.APP_PORT, published.EDGE) as backend:
        with fixture["observe"]() as snapshot:
            link_before = read_link()
            neighbor_before = neighbor_state(bridge, link_before, prior_link)

            def failure(client, status):
                link_after = read_link()
                neighbor_after = neighbor_state(bridge, link_after, prior_link)
                return unverified_reply(client, status, (neighbor_before, neighbor_after,
                                                         otherhost_state(link_before, link_after)))

            loader.stdin.write(f"BIND {veth} {ingress} {group}\n")
            loader.stdin.flush()
            require(loader_line(loader) == "READY", "The verified one-shot binding was not activated")
            client = reply_client_result()
            try:
                output, _ = loader.communicate("READ\n", timeout=10)
            except (subprocess.SubprocessError, OSError):
                raise failure(client, None) from None
            line, _, output = output.partition("\n")
            status = reply_status(line)
            if client != "reply" or loader.returncode != 0 or status is None or status[0] != 0x0ff:
                raise failure(client, status)
            proof = io.StringIO()
            try:
                packets, separator, final = output.rpartition("\ntrial ")
                require(separator, "Missing separate reply counters")
                synacks, echoes, active_cookie, ordinary_drops, ordinary_passes = map(int, final.split())
                require((synacks, echoes) == (1, 1) and active_cookie > 0 and ordinary_drops > 0 and ordinary_passes > 0,
                        "Expected one SYN-ACK and one echo grant with ordinary passes and drops")
                edge_logs = logs(edge)
                with redirect_stdout(proof):
                    lineage = verify_handshake(packets, published.EDGE, snapshot(), edge_logs, True,
                                               provenance=True, request_cookie=True)
                [during] = [row for row in edge_logs if row.startswith("during ")]
                [upstream] = [row.split()[1:] for row in edge_logs if row.startswith("backend ")]
                [app_receipt] = [row.split() for row in logs(app) if row.startswith("accept ")]
                upstream_cookie = int(upstream[0])
                require(during == f"during {active_cookie} connect timeout"
                        and active_cookie not in {lineage.listener, lineage.child} and outside_counts() == before,
                        "The independent receiver saw a new active flow or its denied SYN did not match")
                require(upstream[1] == "reply" and upstream_cookie > 0
                        and upstream_cookie not in {lineage.listener, lineage.child, active_cookie}
                        and app_receipt[4:7] == [published.APP, str(published.APP_PORT), published.EDGE]
                        and backend()[0] > 0, "The separate guarded app did not receive the edge request")
                require(app_cookies.isdisjoint({lineage.listener, lineage.child, active_cookie, upstream_cookie}),
                        "An app egress socket matched a socket on the edge")
            except (RuntimeError, ValueError, TypeError, LookupError, subprocess.SubprocessError, OSError):
                raise failure(client, status) from None
            print(proof.getvalue(), end="", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.parse_args()
    fixture = guest_fixture(tcp=True, provenance=True, request_cookie=True)
    for artifact in (LOADER, f"{LOADER}.bpf.o"):
        meta = Path(artifact).lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0 and not meta.st_mode & 0o022,
                "Expected protected root-owned reply trial artifacts")
    require(not host(PODMAN, "ps", "-aq"), "Expected an unused rootful Podman engine")
    info = json.loads(host(PODMAN, "info", "--format=json"))
    require(info["version"]["Version"] == "5.4.2" and info["host"]["networkBackend"] == "netavark",
            "Expected the approved Podman and network backend")
    bridge = bridge_name()
    with active_receiver(fixture) as counts:
        with guarded(fixture, "app", published.APP, "app") as (app, app_pid, app_guard):
            with guarded(fixture, "edge-exclude", published.EDGE, "edge",
                         mac_address=EDGE_MAC) as (edge, baseline_pid, baseline):
                require(app_guard != baseline, "The original guard programs matched")
                require_edge_link(link_sample(baseline_pid))
                baseline_cookies = active(fixture, edge, counts, (False, False))
                published_exchange(fixture, edge, app, app_pid, baseline_cookies, False, request_cookie=True)
                prior_link = require_edge_link(link_sample(baseline_pid))
            with trial_edge(fixture) as (edge, loader, variant, bound, read_link):
                require(variant != app_guard and variant != baseline, "The variant reused a guard program")
                app_cookies = active(fixture, app, counts, (False, True))
                require(app_cookies.isdisjoint(baseline_cookies), "The app and baseline edge shared an active socket")
                measured_reply(fixture, edge, loader, bound, app, app_pid, counts,
                               app_cookies=app_cookies, bridge=bridge, prior_link=prior_link, read_link=read_link)
    print("PASS one published echo through the guarded app and denied active open to the same client", flush=True)
    print("PASS guarded app denied the client and reached the alternate destination", flush=True)


if __name__ == "__main__":
    main()
