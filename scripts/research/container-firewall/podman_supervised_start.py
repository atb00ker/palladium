"""Exercise one explicitly enrolled first start in a fresh, offline QEMU guest."""

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from docker_guard_recovery import (
    ADAPTER, CONFIG, ENV, INVENTORY, PINS, RESTORE, STAGED, check, digest, private, run, save,
)
from measure import CLIENT, IMAGE
from traffic import client_hello, request

LAB = Path("/root/pd138-podman-proof")
ANCHOR = Path("/var/lib/containers/storage/.palladium")
SOCKET = Path("/run/podman/podman.sock")
FIREWALL_SOCKET = Path("/run/palladium/firewall.sock")
FIREWALL_DAEMON = Path("/usr/bin/palladium-firewalld")
INVENTORY_UNIT = "palladium-inventory.socket"
PODMAN_SOCKET = "podman.socket"
PODMAN_SERVICE = "podman.service"
UNIT_TIMEOUT = 10
CGROUP = Path("/sys/fs/cgroup")
INSTANCE = "proof-supervised-podman"
EGRESS = "cgroup_inet_egress"
REVISIONS = ("inventory_revision", "rules_revision", "status_revision")
PEER = struct.Struct("iII")
MAX_REPLY = 1024 * 1024
EGRESS_SUBNET = "198.18.138.0/29"
EGRESS_GATEWAY = "198.18.138.1"
EGRESS_SUBJECT = "198.18.138.2"
EGRESS_PEER = "198.18.138.3"
EGRESS_PORT = 28138
STOP_START = "podman-managed-start-with-stop"
STOP_POST = "podman-managed-stop-post"
STOP_MESSAGE = "The original Podman init exit was observed after owner loss."
STOP_UNIT_PROPERTIES = {
    "Type": "exec", "ExitType": "main", "RemainAfterExit": "no", "Restart": "no",
    "Delegate": "no", "KillMode": "control-group", "KillSignal": "15", "FinalKillSignal": "9",
    "SendSIGKILL": "yes", "SendSIGHUP": "no", "TimeoutStopUSec": "30s",
}


def podman(*args, **kwargs):
    return run("/usr/bin/podman", "--remote=false", *args, **kwargs)


def require_guest():
    check(os.getuid() == os.geteuid() == 0, "Use a root shell in the disposable guest")
    check(run("systemd-detect-virt", "--vm") == "qemu", "Expected a disposable QEMU guest")
    private(LAB, directory=True)
    check(not any(LAB.iterdir()) and os.listdir("/sys/class/net") == ["lo"],
          "Require an empty opt-in directory and only loopback")
    for path in (CONFIG.parent, ANCHOR.parent):
        entry = path.lstat()
        check(stat.S_ISDIR(entry.st_mode) and entry.st_uid == 0 and not entry.st_mode & 0o022,
              "Unsafe configuration or graph root")
    check(not any(os.path.lexists(path) for path in (CONFIG, RESTORE, ANCHOR)),
          "Expected a fresh guest without existing records")
    for path in (STAGED, PINS):
        if os.path.lexists(path):
            private(path, directory=True)
            check(not any(path.iterdir()), "Expected unused boot-local directories")
    for name in (ADAPTER, INVENTORY, "/usr/lib/palladium/egress.o", "/usr/sbin/bpftool"):
        entry = Path(name).lstat()
        check(stat.S_ISREG(entry.st_mode) and entry.st_uid == 0 and not entry.st_mode & 0o022,
              "Unsafe or missing fixture binary or object")
    check(run("stat", "-f", "-c", "%t", "/sys/fs/bpf") == "cafe4a11", "Mount bpffs first")
    check(run("stat", "-f", "-c", "%t", str(CGROUP)) == "63677270", "Expected cgroup v2")
    sock = SOCKET.lstat()
    check(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 0 and not sock.st_mode & 2,
          "Expected a local rootful Podman socket")
    options = ("ps", "--all", "--quiet", "--no-trunc")
    check(not podman(*options) and not run("/usr/bin/podman", "--remote", "--url",
          f"unix://{SOCKET}", *options), "Expected an unused Podman engine")
    info = json.loads(podman("info", "--format=json"))
    check(info["version"]["Version"] == "5.4.2" and info["store"]["graphRoot"] == str(ANCHOR.parent)
          and info["store"]["graphDriverName"] == "overlay" and info["host"]["networkBackend"] == "netavark"
          and info["host"]["cgroupManager"] == "systemd", "Unexpected Podman setup")
    podman("image", "exists", IMAGE)


def bridge_program(addresses, body):
    return f"__name__ = 'bridge_egress'\n{CLIENT}\nADDRESSES = {addresses!r}\n{body}"


def egress_client():
    return bridge_program([EGRESS_PEER, EGRESS_GATEWAY], f"""
hello = client_hello()
result = [request(address, socket.SOCK_STREAM, {EGRESS_PORT}, hello) for address in ADDRESSES]
print(json.dumps(result), flush=True)
time.sleep(140)
""")


@contextmanager
def receiver_syns(command, table, destination):
    run(*command, "create", "table", "inet", table)
    try:
        run(*command, "add", "chain", "inet", table, "input", "{ type filter hook input priority -100; }")
        run(*command, "add", "rule", "inet", table, "input", "ip", "saddr", EGRESS_SUBJECT,
            "ip", "daddr", destination, "tcp", "dport", str(EGRESS_PORT),
            "tcp", "flags", "&", "(syn | ack)", "==", "syn", "counter")

        def sample():
            chain = json.loads(run(*command, "-j", "list", "chain", "inet", table, "input"))
            counts = [expr["counter"]["packets"] for row in chain["nftables"] if "rule" in row
                      for expr in row["rule"]["expr"] if "counter" in expr]
            check(len(counts) == 1 and type(counts[0]) is int and counts[0] >= 0,
                  "Expected one independent receiver SYN counter")
            return counts[0]

        yield sample
    finally:
        run(*command, "delete", "table", "inet", table)


@contextmanager
def bridge_receivers(network, nonce, *, engine=None):
    engine = podman if engine is None else engine
    with ExitStack() as resources:
        peer = engine("run", "-d", "--pull=never", f"--network={network}", f"--ip={EGRESS_PEER}",
                      "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no", IMAGE,
                      "python", "-c", bridge_program([EGRESS_PEER], f"serve({EGRESS_PORT})"))
        check(re.fullmatch("[0-9a-f]{64}", peer), "Expected the ordinary receiver's full container ID")
        resources.callback(engine, "rm", "-f", peer)
        peer_pid = engine("inspect", "--format", "{{.State.Pid}}", peer)
        check(peer_pid.isdecimal() and int(peer_pid) > 1, "Missing receiver network namespace")
        listener = resources.enter_context(subprocess.Popen(
            ["/usr/bin/python3", "-B", "-c", bridge_program([EGRESS_GATEWAY], f"serve({EGRESS_PORT})")],
            env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        resources.callback(listener.terminate)
        table = f"pd138_{nonce[:12]}"
        peer_syns = resources.enter_context(receiver_syns(["nsenter", "-t", peer_pid, "-n", "nft"], table, EGRESS_PEER))
        host_syns = resources.enter_context(receiver_syns(["nft"], table, EGRESS_GATEWAY))
        deadline = time.monotonic() + 10
        hello = client_hello()
        for destination in (EGRESS_PEER, EGRESS_GATEWAY):
            while request(destination, socket.SOCK_STREAM, EGRESS_PORT, hello) != "reply":
                check(listener.poll() is None and time.monotonic() < deadline,
                      "Both bridge listeners must reply before the supervised start")
                time.sleep(0.05)
        yield lambda: (peer_syns(), host_syns())


def guard_packet_counts(nonce):
    directory = PINS / nonce
    counts_pin = directory / "direct/counts" if (directory / "direct").is_dir() else directory / "counts"
    rows = json.loads(run("bpftool", "-j", "map", "dump", "pinned", str(counts_pin)))
    counts = {row["formatted"]["key"]: row["formatted"]["value"] for row in rows}
    check(set(counts) == set(range(8)) and all(type(n) is int and n >= 0 for n in counts.values()),
          "Invalid guard packet counters")
    return tuple(counts[index] for index in range(8))


def tcp_guard_counts(nonce):
    return guard_packet_counts(nonce)[:2]


def verify_bridge_egress(subject, nonce, deadline, receiver_counts, receiver_before, guard_before,
                         since=None, *, engine=None):
    engine = podman if engine is None else engine
    log_args = ("--since", since) if since else ()
    while True:
        output = engine("logs", *log_args, subject, timeout=min(10, remaining(deadline))).splitlines()
        if output:
            break
        time.sleep(0.05)
    check(len(output) == 1 and json.loads(output[0]) == ["timeout", "reply"],
          "Expected denial first and a TCP reply second")
    denied, allowed = receiver_counts()
    check(denied == receiver_before[0] and allowed > receiver_before[1],
          "Receiver must see no denied SYN and at least one allowed SYN")
    dropped, passed = tcp_guard_counts(nonce)
    check(dropped > guard_before[0] and passed > guard_before[1], "Guard must count TCP drops and allows")


def prepare(nonce, parent, *, start_receivers=None, repository=None, redundant_guard=False):
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    RESTORE.mkdir(mode=0o700)
    ANCHOR.mkdir(mode=0o700)
    save(ANCHOR / "store-id", secrets.token_bytes(32))
    name = f"pd138-supervised-{nonce[:12]}"
    run("systemctl", "start", parent)
    if start_receivers is None:
        podman("network", "create", "--driver=bridge", "--ipv6", name)
        extra = ()
        command = ("/bin/sleep", "140")
        rule = {"mode": "block", "sites": []}
    else:
        podman("network", "create", "--driver=bridge", f"--subnet={EGRESS_SUBNET}",
               f"--gateway={EGRESS_GATEWAY}", name)
        start_receivers(name)
        extra = (f"--ip={EGRESS_SUBJECT}",)
        command = ("python", "-c", egress_client())
        rule = {"mode": "limit", "sites": [EGRESS_GATEWAY]}
    subject = podman(
        "create", "--pull=never", f"--runtime={ADAPTER}", f"--network={name}", f"--name={name}",
        "--ipc=private", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no",
        f"--cgroup-parent={parent}", "--cgroups=no-conmon", *extra, IMAGE, *command,
    )
    check(re.fullmatch("[0-9a-f]{64}", subject), "Expected full Podman ID")
    save(CONFIG, {"version": 1, "instances": [{"id": INSTANCE, "owner_uid": 0, "runtime": "podman",
          "socket": str(SOCKET), "bindings": [{"deployment": name, "container_id": subject}]}]})
    inventory_deadline = time.monotonic() + 15
    while True:
        rows = json.loads(run(INVENTORY, timeout=min(10, remaining(inventory_deadline))))["workloads"]
        matches = [row for row in rows if row["instance"] == INSTANCE and row["display_name"] == name]
        check(len(matches) <= 1, "The stopped fixture binding was ambiguous")
        if matches and matches[0]["reason"] == "container_stopped":
            target = matches[0]["target"]
            break
        reason = matches[0]["reason"] if matches else "missing"
        check(time.monotonic() < inventory_deadline, f"The stopped fixture was unavailable: {reason}")
        time.sleep(0.25)
    run(INVENTORY, "--verify-rootful-stopped-binding", "podman", INSTANCE, target["id"], subject)
    # This fixture provisions approvals only for its own newly created test subject.
    assignment = RESTORE / f"{subject}.assignment"
    plan = {"engine": "podman", "instance": INSTANCE, "container_id": subject,
            "image_id": IMAGE, "target": target, "nonce": list(bytes.fromhex(nonce)),
            "network": name, "generation": 1, "rule": rule}
    if repository is not None:
        plan["image_repository"] = repository
    if redundant_guard:
        plan["guard_profile"] = "redundant"
    save(assignment, plan)
    save(RESTORE / f"{subject}.lock", b"")
    snapshot = run(ADAPTER, "podman-snapshot", subject)
    save(RESTORE / f"{subject}.podman", snapshot.encode() + b"\n")
    save(STAGED / f"{subject}.json", assignment.read_bytes())
    return subject


def staged_assignment(subject):
    path = STAGED / f"{subject}.json"
    private(path)
    record = json.loads(path.read_bytes())
    target = record["target"]
    check(record["engine"] == "podman" and record["instance"] == INSTANCE and record["container_id"] == subject
          and target["kind"] == "container" and re.fullmatch("[0-9a-f]{64}", target["id"]),
          "Staged assignment does not match the enrolled Podman subject")
    return record


def staged_target(subject):
    return staged_assignment(subject)["target"]


def pinned(parent, nonce, *, execute=None):
    execute = run if execute is None else execute
    hooks = json.loads(execute("bpftool", "-j", "cgroup", "show", str(CGROUP / parent)))
    check(all(hook["attach_type"] == EGRESS and hook["attach_flags"] == "multi" for hook in hooks),
          "Unexpected parent attachment flags")
    directory = PINS / nonce

    def read_program(location, expected):
        pin, = [item for item in location.iterdir() if re.fullmatch("[0-9a-f]{64}", item.name)]
        program = json.loads(execute("bpftool", "-j", "prog", "show", "pinned", str(pin)))
        check(program["name"] == expected, "Unexpected pinned program")
        return program["id"]

    if (directory / "dispatcher").is_dir():
        direct = read_program(directory / "direct", "pd_egress")
        dispatcher = read_program(directory / "dispatcher", "pd_dispatch")
        routed = read_program(directory / "routed", "pd_egress")
        check(sorted(hook["id"] for hook in hooks) == sorted([direct, dispatcher])
              and len({direct, dispatcher, routed}) == 3, "Unexpected redundant parent programs")
        return direct, dispatcher, routed
    program = read_program(directory, "pd_egress")
    check([hook["id"] for hook in hooks] == [program], "Unexpected direct parent program")
    return program


def service_status(unit, deadline):
    fields = "MainPID,ExecMainPID,ExecMainStatus,SubState,Result,ActiveState,InvocationID,Restart,NRestarts"
    return dict(line.split("=", 1) for line in run(
        "systemctl", "show", unit, f"--property={fields}", timeout=min(10, remaining(deadline)),
    ).splitlines())


def wait_result(unit, path, *, deadline=None, live=False, predecessor=None):
    if deadline is None:
        deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        status = service_status(unit, deadline)
        if status["MainPID"] == "0" and status["ExecMainPID"] != "0":
            check(not live, "The managed supervisor exited before its live result was observed")
            check(status["Result"] == "success" and status["SubState"] == "exited"
                  and status["ExecMainStatus"] == "0" and path.is_file(), "Missing verified completion")
            return int(status["ExecMainPID"])
        if live and path.is_file() and (predecessor is None or digest(path) != predecessor):
            owner = int(status["MainPID"])
            check(owner > 1 and status["ExecMainPID"] == str(owner) and status["ActiveState"] == "active"
                  and status["SubState"] == "running", "Completion has no live managed supervisor")
            return owner
        time.sleep(min(0.5, remaining(deadline)))
    raise RuntimeError("No supervisor result before deadline")


def verify_managed_service(unit, owner, invocation, deadline, *, live):
    status = service_status(unit, deadline)
    check(status["InvocationID"] == invocation and status["ExecMainPID"] == str(owner)
          and status["MainPID"] == (str(owner) if live else "0")
          and status["SubState"] == ("running" if live else "exited") and status["ActiveState"] == "active"
          and status["Result"] == "success" and status["ExecMainStatus"] == "0"
          and status["Restart"] == "no" and status["NRestarts"] == "0", "Managed service lifetime changed")


def verify_released_locks(subject, deadline):
    for suffix in ("attempt", "lock"):
        path = RESTORE / f"{subject}.{suffix}"
        private(path)
        with path.open("rb") as lock:
            while True:
                remaining(deadline)
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(min(0.05, remaining(deadline)))


def verify_records(subject, boot, owner, attempt, result, program, *, stop_on_owner_death=False,
                   acquisition=None, predecessor=None):
    private(attempt)
    private(result)
    record = json.loads(attempt.read_bytes())
    completion = json.loads(result.read_bytes())
    expected_fields = {"version", "receipt", "started_at", "program"}
    if isinstance(program, tuple):
        expected_fields.add("restart")
    check(type(completion) is dict and set(completion) == expected_fields
          and type(completion["version"]) is int and completion["version"] == 1
          and type(completion["started_at"]) is str and 1 <= len(completion["started_at"].encode()) <= 64
          and not completion["started_at"].startswith("0001-"), "Unexpected completion record")
    if isinstance(program, tuple):
        restart = completion["restart"]
        check(set(restart) == {"stopped_base", "generated_config"}
              and all(len(bytes(value)) == 32 and any(value) for value in restart.values()),
              "Unexpected restart comparison")
    receipt = completion["receipt"]
    client = receipt["client"]
    programs = program if isinstance(program, tuple) else (program,)
    domain = b"palladium.guard.program.v2" if isinstance(program, tuple) else b"palladium.guard.program.v1"
    comparison = hashlib.sha256(domain + bytes(client["digest"])
                                + b"".join(item.to_bytes(8, "big") for item in programs)).digest()
    check(type(completion["program"]) is list and bytes(completion["program"]) == comparison,
          "Unexpected recorded guard comparison")
    version = 4 if acquisition is not None else (3 if stop_on_owner_death else 2)
    if predecessor is not None:
        version = 5
        check(bytes(record["predecessor"]).hex() == predecessor, "Unexpected restart predecessor")
    if acquisition is not None:
        check(bytes(record["acquisition"]) == acquisition, "Expected the original acquisition binding")
    if stop_on_owner_death:
        namespace = receipt.get("pid_namespace")
        check(record.get("mode") == "stop_on_owner_death" and isinstance(namespace, list)
              and len(namespace) == 2 and all(type(value) is int and value > 0 for value in namespace),
              "Expected the v3 owner-loss evidence")
    check(record["version"] == version and record["boot"] == boot and record["id"] == subject
          and record["instance"] == INSTANCE and record["controller"]["owner"]["pid"] == owner
          and all(len(bytes(value)) == 32 and any(value) for value in (
              record["approval"]["persistent"], record["approval"]["live"], record["checksum"]))
          and client["marker"] == [attempt.stat().st_dev, attempt.stat().st_ino]
          and bytes(client["digest"]).hex() == digest(attempt), "Unrelated launch result")
    scope = f"{record['label']}-" if isinstance(program, tuple) else ""
    for phase in ("client", "create", "created", "start", "started"):
        path = STAGED / f"{subject}.podman-{scope}{phase}"
        private(path)
        expected = client if phase in ("client", "create") else receipt
        check(json.loads(path.read_bytes()) == expected, "Unexpected phase record")
    check(not os.path.lexists(STAGED / f"{subject}.podman-{scope}delete"), "Unexpected cleanup")
    return completion


def identity(path):
    entry = path.stat()
    return [entry.st_dev, entry.st_ino]


def verify_monitor(unit, receipt, *, owner=None):
    monitor = receipt["monitor"]
    pid = monitor["pid"]
    proc = Path(f"/proc/{pid}")
    members = (CGROUP / "system.slice" / unit / "cgroup.procs").read_text().splitlines()
    expected = [str(pid)] if owner is None else [str(pid), str(owner)]
    check(pid > 1 and sorted(members) == sorted(expected) and identity(proc) == monitor["directory"]
          and (proc / "exe").samefile("/usr/bin/conmon"), "Unexpected surviving conmon")


def verify_child(subject, parent, receipt, program, *, deadline=None, started_at=None):
    if deadline is None:
        inspect = podman("inspect", "--type=container", subject)
    else:
        inspect = podman("inspect", "--type=container", subject, timeout=min(10, remaining(deadline)))
    child = CGROUP / parent / f"libpod-{subject}.scope/container"
    record, = json.loads(inspect)
    state = record["State"]
    pid = state["Pid"]
    proc = Path(f"/proc/{pid}")
    check(record["Id"] == subject and state["Running"] is True and pid > 1
          and (started_at is None or state["StartedAt"] == started_at)
          and receipt["process"] == [pid, proc.stat().st_ino, child.stat().st_ino],
          "Unexpected running init")
    expected = f"0::/{child.relative_to(CGROUP)}\n"
    check((proc / "cgroup").read_text() == expected and identity(proc / "ns/net") == receipt["network"],
          "Incorrect init cgroup or network namespace")
    command = ("bpftool", "-j", "cgroup", "show", str(child), "effective")
    effective = json.loads(run(*command) if deadline is None else run(*command, timeout=min(10, remaining(deadline))))
    attached = sorted(program[:2]) if isinstance(program, tuple) else [program]
    check(sorted(entry["id"] for entry in effective if entry["attach_type"] == EGRESS) == attached,
          "Unexpected effective egress on the live init")
    check((proc / "cgroup").read_text() == expected
          and receipt["process"] == [pid, proc.stat().st_ino, child.stat().st_ino],
          "Init placement changed during observation")


def daemon_pid():
    run("systemctl", "is-active", "--quiet", "palladium-firewalld.service")
    run("systemctl", "is-active", "--quiet", INVENTORY_UNIT)
    pid = int(run("systemctl", "show", "palladium-firewalld.service", "--value", "--property=MainPID"))
    daemon = FIREWALL_DAEMON.lstat()
    endpoint = FIREWALL_SOCKET.lstat()
    check(pid > 1 and stat.S_ISREG(daemon.st_mode) and daemon.st_uid == 0 and not daemon.st_mode & 0o022
          and Path(f"/proc/{pid}/exe").samefile(FIREWALL_DAEMON)
          and stat.S_ISSOCK(endpoint.st_mode) and endpoint.st_uid == 0 and not endpoint.st_mode & 0o007,
          "Expected the installed root firewall daemon and its local socket")
    return pid


def remaining(deadline):
    seconds = deadline - time.monotonic()
    check(seconds > 0, "Observation exceeded its deadline")
    return seconds


def public_request(pid, operation, deadline=None, **fields):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(min(3, remaining(deadline)) if deadline is not None else 3)
        stream.connect(str(FIREWALL_SOCKET))
        peer, uid, _ = PEER.unpack(stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))
        check(peer == pid and uid == 0, "Installed firewall daemon peer changed")
        stream.sendall(json.dumps({"version": 2, "op": operation, **fields}).encode() + b"\n")
        with stream.makefile("rb") as response:
            line = response.readline(MAX_REPLY + 1)
    check(len(line) <= MAX_REPLY and line.endswith(b"\n"), "Invalid firewall reply framing")
    return json.loads(line)


def public_read(pid, operation, deadline=None, **fields):
    reply = public_request(pid, operation, deadline, **fields)
    check(reply.get("ok") is True and isinstance(reply.get("result"), dict), "Firewall read failed")
    return reply["result"]


def public_sample(pid, target, deadline=None, *, watcher=None, offline_reason=None):
    def revisions(result):
        return tuple(result.get(key) for key in REVISIONS)

    capabilities = public_read(pid, "capabilities", deadline)
    stamps = revisions(capabilities["revisions"])
    if watcher is not None:
        check(isinstance(stamps[0], str) and stamps[0].partition(":")[0] == watcher,
              "Installed inventory watcher changed")
    if "container" not in capabilities["workload_kinds"] or not all(
        isinstance(item, str) and item for item in stamps
    ):
        return None
    workloads = public_read(pid, "workloads", deadline)
    rules = public_read(pid, "rules", deadline)
    later = public_read(pid, "capabilities", deadline)
    if watcher is not None:
        for report in (workloads, rules, later["revisions"]):
            revision = report.get("inventory_revision")
            check(isinstance(revision, str) and revision.partition(":")[0] == watcher,
                  "Installed inventory watcher changed")
    if not (stamps == revisions(workloads) == revisions(rules) == revisions(later["revisions"])):
        return None
    selected = [row for row in workloads["workloads"] if row["target"] == target]
    if not selected:
        return None
    check(len(selected) == 1, "Expected one enrolled public workload")
    row = selected[0]
    check(row["instance"] == INSTANCE and row["runtime"] == "podman" and row["owner_uid"] == 0,
          "Public workload does not match the enrolled Podman owner and instance")
    check(not any(rule["target"] == target for rule in rules["rules"]),
          "Private enrollment unexpectedly appeared in public rules")
    if row["coverage"] == "offline" and row["incarnation"] is None:
        if offline_reason is not None:
            check(row["reason"] == offline_reason, "Unexpected reason for the offline Podman workload")
            return stamps, None
        return None
    incarnation = row["incarnation"]
    check(isinstance(incarnation, str), "Expected a live public incarnation")
    reported_watcher, _, stamp = incarnation.partition(":")
    check(row["coverage"] == "unsupported" and row["reason"] == "first_packet_unverified"
          and reported_watcher and reported_watcher == stamps[0].partition(":")[0] and re.fullmatch("[0-9a-f]{64}", stamp),
          "Expected unsupported coverage on the live enrolled public workload")
    return (stamps, incarnation) if offline_reason is None else None


def wait_public_sample(pid, target):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        sample = public_sample(pid, target)
        if sample is not None:
            return sample
        time.sleep(0.5)
    raise RuntimeError("Installed daemon did not report the exact live workload with coherent revisions")


def inventory_absent(pid, target, policy, deadline):
    caps = public_read(pid, "capabilities", deadline)
    if "inventory_revision" in caps["revisions"]:
        return False
    workloads = public_read(pid, "workloads", deadline)
    rules = public_read(pid, "rules", deadline)
    later = public_read(pid, "capabilities", deadline)
    for snapshot in (caps["revisions"], workloads, rules, later["revisions"]):
        check(tuple(snapshot[key] for key in REVISIONS[1:]) == policy,
              "Policy or status revision changed during inventory outage")
    return (caps["workload_kinds"] == later["workload_kinds"] == ["application"]
            and "inventory_revision" not in later["revisions"] and "inventory_revision" not in workloads
            and "inventory_revision" in rules and rules["inventory_revision"] is None
            and not any(row["target"]["kind"] == "container" for row in workloads["workloads"])
            and not any(row["target"] == target for row in rules["rules"]))


def validate_block(pid, target, rule, revision, incarnation, deadline, error=None):
    reply = public_request(pid, "validate", deadline, target=target, rule=rule,
                           expected_revision=revision, expected_incarnation=incarnation)
    if error is None:
        check(reply == {"ok": True, "result": {"can_activate": False, "reason": "first_packet_unverified"}},
              "Expected the bound restrictive rule to remain unsupported")
    else:
        check(reply.get("ok") is False and "result" not in reply and reply["error"]["code"] == error,
              f"Expected Validate to report {error}")


def wait_inventory(probe, deadline):
    while True:
        remaining(deadline)
        sample = probe()
        if sample:
            return sample
        time.sleep(min(0.5, remaining(deadline)))


def inventory_cycle(pid, subject, target, baseline, deadline, observe):
    assignment = staged_assignment(subject)
    rule = assignment["rule"]
    check(assignment["target"] == target and rule == {"mode": "block", "sites": []},
          "Inventory restart requires the exact staged restrictive rule")
    initial = public_sample(pid, target, deadline)
    check(initial is not None and initial == baseline, "Public view changed before the inventory restart")
    stamps, old = initial
    policy = stamps[1:]
    revision = policy[0]
    saved = public_read(pid, "export", deadline)
    validate_block(pid, target, rule, revision, old, deadline)
    try:
        run("systemctl", "stop", INVENTORY_UNIT, timeout=remaining(deadline))
        wait_inventory(lambda: inventory_absent(pid, target, policy, deadline), deadline)
        validate_block(pid, target, rule, revision, old, deadline, error="unavailable")
        observe(deadline)
        check(inventory_absent(pid, target, policy, deadline) and public_read(pid, "export", deadline) == saved,
              "Public inventory or saved policy changed during the outage observation")
    finally:
        run("systemctl", "start", INVENTORY_UNIT, timeout=10)

    restored, fresh = wait_inventory(lambda: public_sample(pid, target, deadline), deadline)
    check(restored[1:] == policy and restored[0].partition(":")[0] != stamps[0].partition(":")[0] and fresh != old,
          "Inventory reconnect did not issue a new watcher and incarnation with stable policy and status")
    validate_block(pid, target, rule, revision, old, deadline, error="stale_target")
    validate_block(pid, target, rule, revision, fresh, deadline)
    observe(deadline)
    check(public_sample(pid, target, deadline) == (restored, fresh) and public_read(pid, "export", deadline) == saved,
          "Public view or saved policy changed after inventory recovery")
    remaining(deadline)


def require_podman_units():
    for unit in (PODMAN_SOCKET, PODMAN_SERVICE):
        output = run("systemctl", "show", unit, "--all", "--property=LoadState,FragmentPath,DropInPaths,KillMode,Listen",
                     timeout=UNIT_TIMEOUT)
        props = dict(line.split("=", 1) for line in output.splitlines())
        check(props["LoadState"] == "loaded" and not props["DropInPaths"]
              and Path(props["FragmentPath"]).resolve() == Path("/usr/lib/systemd/system") / unit,
              "Expected the stock Podman API units")
        if unit == PODMAN_SOCKET:
            check(props["Listen"] == f"{SOCKET} (Stream)", "Expected only the rootful Podman API listener")
        else:
            check(props["KillMode"] == "process", "Expected Podman API shutdown to spare other processes")
    run("systemctl", "is-active", "--quiet", PODMAN_SOCKET, timeout=UNIT_TIMEOUT)


@contextmanager
def pin_endpoint():
    # Keep the old socket inode allocated until the replacement has been verified.
    descriptor = os.open(SOCKET, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        entry = os.fstat(descriptor)
        check(stat.S_ISSOCK(entry.st_mode) and entry.st_uid == 0 and entry.st_nlink == 1
              and not entry.st_mode & 0o002, "Unsafe rootful Podman API socket")
        endpoint = [entry.st_dev, entry.st_ino]
        check(identity(SOCKET) == endpoint, "Podman API endpoint changed while pinning")
        yield descriptor, endpoint
    finally:
        os.close(descriptor)


def remote_record(descriptor, endpoint, subject, deadline):
    url = f"unix:///proc/{os.getpid()}/fd/{descriptor}"
    record, = json.loads(run("/usr/bin/podman", "--remote", "--url", url,
                             "inspect", "--type=container", subject, timeout=min(10, remaining(deadline))))
    check(identity(SOCKET) == endpoint, "Podman API socket changed during inspection")
    check(record["Id"] == subject, "Remote Podman inspection did not find the original container")
    return record


def verify_remote(descriptor, endpoint, subject, init, deadline):
    state = remote_record(descriptor, endpoint, subject, deadline)["State"]
    check(state["Pid"] == init and state["Running"] is True,
          "Remote Podman inspection did not find the original live init")
    return state


def launch_evidence(nonce):
    pin_directory = PINS / nonce
    records = [CONFIG, ANCHOR / "store-id", *RESTORE.iterdir(), *STAGED.iterdir()]
    return ({path: (identity(path), digest(path)) for path in records},
            {path: identity(path) for path in [pin_directory, *pin_directory.rglob("*")]})


def policy_sample(pid, deadline):
    rules = public_read(pid, "rules", deadline)
    del rules["inventory_revision"]
    return rules, public_read(pid, "status", deadline), public_read(pid, "export", deadline)


def cycle_podman(pid, target, watcher, policy, saved, deadline, verify):
    outage_deadline = min(deadline, time.monotonic() + 40)
    try:
        run("systemctl", "stop", PODMAN_SOCKET, PODMAN_SERVICE,
            timeout=min(UNIT_TIMEOUT, remaining(outage_deadline)))
        state = run("systemctl", "show", PODMAN_SOCKET, PODMAN_SERVICE, "--value", "--property=ActiveState",
                    timeout=min(UNIT_TIMEOUT, remaining(outage_deadline)))
        check(state.split() == ["inactive", "inactive"], "Expected both Podman API units to be inactive")
        outage, _ = wait_inventory(
            lambda: public_sample(pid, target, outage_deadline, watcher=watcher, offline_reason="runtime_offline"),
            outage_deadline,
        )
        check(outage[1:] == policy and policy_sample(pid, outage_deadline) == saved,
              "Rules, status or confirmed policy changed during the Podman API outage")
        verify(outage_deadline)
    finally:
        # Cleanup has its own budget even when the observation or stop command times out.
        run("systemctl", "start", PODMAN_SOCKET, timeout=UNIT_TIMEOUT)


def engine_cycle(pid, subject, target, baseline, deadline, init, verify):
    assignment = staged_assignment(subject)
    rule = assignment["rule"]
    check(assignment["target"] == target and rule == {"mode": "block", "sites": []},
          "Podman API restart requires the exact staged restrictive rule")
    stamps, old = baseline
    watcher = stamps[0].partition(":")[0]
    policy = stamps[1:]
    saved = policy_sample(pid, deadline)
    check(public_sample(pid, target, deadline, watcher=watcher) == baseline,
          "Public view changed before the Podman API restart")
    validate_block(pid, target, rule, policy[0], old, deadline)
    with pin_endpoint() as (descriptor, endpoint):
        verify_remote(descriptor, endpoint, subject, init, deadline)
        observation = run(ADAPTER, "podman-observe-init", subject, timeout=min(10, remaining(deadline)))
        check(observation.startswith("init_guard_observed ") and identity(SOCKET) == endpoint,
              "Expected positive observation through the original Podman API endpoint")
        verify(deadline)
        cycle_podman(pid, target, watcher, policy, saved, deadline, verify)
        with pin_endpoint() as (replacement, current):
            check(current != endpoint, "Podman API socket device and inode were reused")
            verify_remote(replacement, current, subject, init, deadline)
            verify(deadline)
            restored, fresh = wait_inventory(
                lambda: public_sample(pid, target, deadline, watcher=watcher), deadline
            )
            check(restored[1:] == policy and fresh != old,
                  "Expected a fresh incarnation with stable rules and status")
            validate_block(pid, target, rule, policy[0], old, deadline, error="stale_target")
            validate_block(pid, target, rule, policy[0], fresh, deadline)
            observation = subprocess.run(
                [ADAPTER, "podman-observe-init", subject], env=ENV, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=min(10, remaining(deadline)),
            )
            check(observation.returncode == 1 and not observation.stdout
                  and observation.stderr.startswith("Palladium: records_unverified "),
                  "Expected records_unverified after the Podman API returned")
            verify(deadline)
            verify_remote(replacement, current, subject, init, deadline)
            check(public_sample(pid, target, deadline, watcher=watcher) == (restored, fresh)
                  and policy_sample(pid, deadline) == saved,
                  "Public workload, rules, status or confirmed policy changed after the Podman API restart")
    remaining(deadline)


class ObservationWindow:
    """A late, failed or uncertain sample permanently closes this one trial."""

    def __init__(self, deadline, probe):
        self.deadline = deadline
        self.probe = probe
        self.until = deadline

    def sample(self):
        check(self.until is not None, "Observation window already closed")
        start = time.monotonic()
        limit = min(self.until, start + 15)
        self.until = None
        remaining(limit)
        observed = self.probe(limit)
        remaining(limit)
        if observed is True:
            self.until = min(self.deadline, start + 25)
        return observed


@contextmanager
def missing_pin(nonce):
    pin, = [path for path in (PINS / nonce).iterdir() if re.fullmatch("[0-9a-f]{64}", path.name)]
    unavailable = pin.with_name("unavailable")
    check(not os.path.lexists(unavailable), "Expected an unused temporary pin name")
    # Keep the effective guard attached while its required observation evidence is missing.
    pin.rename(unavailable)
    try:
        yield
    finally:
        unavailable.rename(pin)


def observe_init(subject, deadline):
    return subprocess.run(
        [ADAPTER, "podman-observe-init", subject], env=ENV, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=min(10, remaining(deadline)), check=False,
    )


def observe_guard(subject, deadline):
    reply = observe_init(subject, deadline)
    if reply.returncode == 0 and not reply.stderr and reply.stdout.startswith("init_guard_observed "):
        return True
    check(reply.returncode == 1 and not reply.stdout and reply.stderr.startswith("Palladium: guard_unverified "),
          "Unexpected private init observation")
    return False


def guard_window(pid, subject, target, public, deadline, receipt, program, evidence):
    assignment = staged_assignment(subject)
    check(assignment["target"] == target and assignment["rule"] == {"mode": "block", "sites": []},
          "Expected the original restrictive assignment")
    nonce = bytes(assignment["nonce"]).hex()
    parent = f"palladium{nonce}.slice"
    saved = policy_sample(pid, deadline)
    check("pending" not in saved[1] and "reason" not in saved[1], "Expected no pending policy trial")
    init = receipt["process"][0]
    with ExitStack() as stack:
        descriptor, endpoint = stack.enter_context(pin_endpoint())
        processes = select.poll()
        for process in (init, receipt["monitor"]["pid"], pid):
            handle = os.pidfd_open(process)
            stack.callback(os.close, handle)
            processes.register(handle, select.POLLIN)

        def verify(limit):
            check(public_sample(pid, target, limit) == public and policy_sample(pid, limit) == saved,
                  "Public identity, policy or status changed")
            check(launch_evidence(nonce)[0] == evidence[0] and identity(SOCKET) == endpoint
                  and not processes.poll(0), "Pinned process, endpoint or launch record changed")

        def probe(limit):
            verify(limit)
            positive = observe_guard(subject, limit)
            verify_remote(descriptor, endpoint, subject, init, limit)
            verify_monitor(f"palladium-podman-{subject}.service", receipt)
            verify_child(subject, parent, receipt, program, deadline=limit)
            if positive:
                def execute(*command):
                    return run(*command, timeout=min(10, remaining(limit)))

                check(pinned(parent, nonce, execute=execute) == program and launch_evidence(nonce) == evidence,
                      "Original guard identity changed")
            verify(limit)
            return positive

        window = ObservationWindow(deadline, probe)
        check(window.sample() is True and window.sample() is True, "Expected two timely verified observations")
        with missing_pin(nonce):
            check(window.sample() is False, "Expected private guard refusal with the pin unavailable")
        fresh = ObservationWindow(deadline, probe)
        check(fresh.sample() is True and window.until is None, "Fresh evidence revived an invalid observation")


def policy_matches(saved, current, stage):
    if saved == current:
        return True
    shared = ("rules_revision", "status_revision", "policy_version", "saved_policy_version")
    fields = (
        ("rules", (*shared, "rules")),
        ("status", (*shared, "on", "enforcing", "pending", "reason", "activity_generation", "activity_sequence")),
        ("export", ("version", "policy", "containers")),
    )
    for (name, keys), previous, observed in zip(fields, saved, current, strict=True):
        if previous != observed:
            changed = previous.keys() ^ observed.keys()
            changed.update(key for key in previous.keys() & observed.keys() if previous[key] != observed[key])
            labels = [key for key in keys if key in changed]
            if changed.difference(keys):
                labels.append("other")
            print("Changed", stage, name, *labels, flush=True)
    return False


def activity_parts(page):
    network = None
    other = []
    ids = set()
    for row in page["entries"]:
        key = row["id"]
        check(isinstance(key, str) and key and key not in ids, "Invalid retained Activity ID")
        ids.add(key)
        if row.get("kind") != "change" or row.get("change") != "network":
            other.append(row)
            continue
        check(network is None and re.fullmatch(r"[1-9][0-9]{0,18}", key)
              and set(row) == {"id", "kind", "change", "first", "last", "count"}
              and all(type(row[field]) is int and row[field] > 0 for field in ("count", "first", "last"))
              and row["last"] >= row["first"], "Unexpected Network Activity shape")
        network = row
    return {**page, "entries": other}, network


def network_delta(initial, current):
    previous, old = activity_parts(initial)
    latest, new = activity_parts(current)
    check(previous == latest, "Unexpected retained Activity change")
    if old == new:
        return 0, None
    check(new is not None, "Network Activity was deleted")
    if old is not None:
        check(new["id"] == old["id"] and new["first"] == old["first"] and new["last"] >= old["last"],
              "Network Activity identity changed")
    count = new["count"] - (old["count"] if old else 0)
    check(1 <= count <= 2, "Expected at most two host network changes for one bridge")
    return count, new


def check_journal(read, generation, cursor, count, network):
    # A range folds updates by stable ID. A single-step read returns the current
    # row for that ID, even when both bridge transitions updated the same row.
    seen = {cursor}
    for index in range(count + 1):
        delta = read(cursor)
        following = delta["changes_cursor"]
        advanced = index < count
        check(isinstance(following, str) and following
              and (following not in seen if advanced else following == cursor),
              "Unexpected Activity cursor movement")
        expected = {"generation": generation, "upserts": [network] if advanced else [], "deleted": [],
                    "changes_cursor": following, "has_more": index + 1 < count}
        check(json.dumps(delta, sort_keys=True) == json.dumps(expected, sort_keys=True),
              "Unexpected Activity journal change")
        seen.add(following)
        cursor = following


@contextmanager
def activity_window(pid, deadline, saved):
    grants = ["activity.read"]
    token = public_read(pid, "open_scoped_session", deadline, grants=grants)["session"]
    check(isinstance(token, str) and token, "Expected a scoped Activity session")

    def revisions():
        caps = public_read(pid, "capabilities", deadline, session=token)
        check(caps["permissions"] == grants, "Expected Activity read access only")
        stamps = caps["revisions"]
        generation, sequence = stamps["activity_generation"], stamps["activity_sequence"]
        check(isinstance(generation, str) and generation and isinstance(sequence, str) and sequence,
              "Expected an Activity generation and journal sequence")
        return generation, sequence

    def page():
        result = public_read(pid, "activity", deadline, session=token, limit=256)
        cursor = result.pop("changes_cursor")
        rows = result["entries"]
        check(isinstance(cursor, str) and cursor and result["older_cursor"] is None
              and isinstance(rows, list), "Expected one complete Activity page")
        check(all(isinstance(row, dict) and "destination" not in row and "domain" not in row for row in rows),
              "Expected destination-redacted Activity")
        return result, cursor

    def changes(cursor):
        return public_read(pid, "activity_changes", deadline, session=token, cursor=cursor, limit=1)

    try:
        generation, sequence = revisions()
        initial, cursor = page()
        rules, status, export = saved
        check(initial["generation"] == generation == status["activity_generation"]
              and status["activity_sequence"] == sequence and re.fullmatch(r"0|[1-9][0-9]{0,19}", sequence),
              "Activity revisions changed before exit")
        check(policy_matches(saved, policy_sample(pid, deadline), "after initial Activity page"),
              "Confirmed policy or status changed before exit")
        yield
        current, _ = page()
        count, network = network_delta(initial, current)
        check_journal(changes, generation, cursor, count, network)
        expected = str(int(sequence) + count)
        check(revisions() == (generation, expected), "Unexpected Activity revision after exit")
        confirmed = (rules, {**status, "activity_sequence": expected}, export)
        check(policy_matches(confirmed, policy_sample(pid, deadline), "after exit"),
              "Confirmed policy or status changed after exit")
        if count:
            print("Observed generic host Network Activity with matching journal updates")
    finally:
        closed = public_read(pid, "close_session", session=token)
        check(closed.get("closed") is True, "Could not close the scoped Activity session")


def wait_original_exit(init, deadline, *, owner=None):
    # The existing sleep command finishes on its own. The owner must not exit first.
    exits = select.poll()
    exits.register(init, select.POLLIN)
    if owner is not None:
        exits.register(owner, select.POLLIN)
    events = dict(exits.poll(max(1, int(remaining(deadline) * 1000))))
    init_ready = events.get(init, 0) & select.POLLIN
    if owner is not None and events.get(owner, 0) & select.POLLIN:
        check(init_ready, "Managed supervisor exited before the original init")
    check(init_ready, "The original init did not exit before the deadline")


def natural_exit(pid, subject, target, public, deadline, completion, program, *, check_activity=False, owner=None):
    receipt = completion["receipt"]
    started_at = completion["started_at"]
    assignment = staged_assignment(subject)
    rule = assignment["rule"]
    check(assignment["target"] == target and rule == {"mode": "block", "sites": []},
          "Expected the original restrictive assignment")
    nonce = bytes(assignment["nonce"]).hex()
    parent = f"palladium{nonce}.slice"
    parent_path = CGROUP / parent
    parent_id = identity(parent_path)
    evidence = launch_evidence(nonce)
    saved = policy_sample(pid, deadline)
    check("pending" not in saved[1] and "reason" not in saved[1], "Expected no pending policy trial")
    stamps, incarnation = public
    watcher = stamps[0].partition(":")[0]
    init = receipt["process"][0]
    monitor = receipt["monitor"]["pid"]
    unit = f"palladium-podman-{subject}.service"
    supervised = (init, monitor, pid)
    if owner is not None:
        controller = json.loads((RESTORE / f"{subject}.attempt").read_bytes())["controller"]
        invocation = controller["invocation"]
        check(owner not in supervised and re.fullmatch("[0-9a-f]{32}", invocation)
              and controller["owner"] == {"pid": owner, "directory": identity(Path(f"/proc/{owner}"))},
              "Managed owner does not match the original attempt")
        supervised += (owner,)

    def execute(*args):
        return run(*args, timeout=min(10, remaining(deadline)))

    def stopped_sample():
        return public_sample(pid, target, deadline, watcher=watcher, offline_reason="container_stopped")

    with ExitStack() as stack:
        descriptor, endpoint = stack.enter_context(pin_endpoint())
        held = select.poll()
        handles = {}
        for process in supervised:
            handle = os.pidfd_open(process)
            stack.callback(os.close, handle)
            held.register(handle, select.POLLIN)
            handles[process] = handle
        running = verify_remote(descriptor, endpoint, subject, init, deadline)
        check(running.get("StartedAt") == started_at, "The remote init start time differs from the supervisor result")
        check(public_sample(pid, target, deadline, watcher=watcher) == public, "Original public incarnation changed")
        if check_activity:
            stack.enter_context(activity_window(pid, deadline, saved))
        validate_block(pid, target, rule, stamps[1], incarnation, deadline)
        if owner is None:
            check(observe_guard(subject, deadline), "Expected a positive private snapshot before exit")
        else:
            verify_managed_service(unit, owner, invocation, deadline, live=True)
            verify_released_locks(subject, min(deadline, time.monotonic() + 10))
        verify_monitor(unit, receipt, owner=owner)
        verify_child(subject, parent, receipt, program, deadline=deadline, started_at=started_at)
        check(not held.poll(0) and pinned(parent, nonce, execute=execute) == program,
              "Original process or guard changed before exit")

        wait_original_exit(handles[init], deadline, owner=handles.get(owner))
        stopped, _ = wait_inventory(stopped_sample, deadline)
        check(stopped[0] != stamps[0] and stopped[1:] == stamps[1:],
              "Expected a fresh stopped observation with the same rules and status")
        local, = json.loads(podman("inspect", "--type=container", subject, timeout=min(10, remaining(deadline))))
        remote = remote_record(descriptor, endpoint, subject, deadline)
        for record in (local, remote):
            state = record["State"]
            check(record["Id"] == subject and state["Status"] in ("stopped", "exited")
                  and state["Running"] is False and state["Pid"] == 0 and state["ExitCode"] == 0
                  and state["StartedAt"] == started_at,
                  "Expected natural completion of the same supervised container")
        if owner is None:
            observation = observe_init(subject, deadline)
            check(observation.returncode == 1 and not observation.stdout
                  and observation.stderr.startswith("Palladium: init_unverified "),
                  "Expected private observation to refuse after the original init exited")
        else:
            result = RESTORE / f"{subject}.podman-result"
            check(wait_result(unit, result, deadline=deadline) == owner,
                  "A different managed supervisor reported completion")
            verify_managed_service(unit, owner, invocation, deadline, live=False)
            while True:
                message = execute("journalctl", "--quiet", "--no-pager", "--output=cat",
                                  f"_SYSTEMD_INVOCATION_ID={invocation}", f"_PID={owner}")
                if message:
                    check(message == "The original Podman init exited.", "Unexpected managed service output")
                    break
                time.sleep(min(0.5, remaining(deadline)))
        validate_block(pid, target, rule, stamps[1], incarnation, deadline, error="stale_target")
        check(stopped_sample() == (stopped, None), "Stopped inventory changed after exit")
        if owner is None and not check_activity:
            check(policy_matches(saved, policy_sample(pid, deadline), "after exit"),
                  "Confirmed policy or status changed after exit")
        check(handles[pid] not in dict(held.poll(0)) and identity(SOCKET) == endpoint
              and identity(parent_path) == parent_id and pinned(parent, nonce, execute=execute) == program
              and "populated 0" in (parent_path / "cgroup.events").read_text().splitlines()
              and launch_evidence(nonce) == evidence, "Exit changed the installed daemon, parent guard or records")
    remaining(deadline)


def stop_unit_state(unit, deadline):
    fields = (*STOP_UNIT_PROPERTIES, "MainPID", "ExecMainPID", "ExecMainCode", "ExecMainStatus", "ControlPID",
              "Result", "ActiveState", "SubState", "InvocationID", "NRestarts")
    props = dict(line.split("=", 1) for line in run(
        "systemctl", "show", "--all", unit, f"--property={','.join(fields)}", timeout=min(10, remaining(deadline)),
    ).splitlines())
    check(all(props.get(key) == value for key, value in STOP_UNIT_PROPERTIES.items()) and props["NRestarts"] == "0",
          "Owner-loss unit profile changed")
    return props


def stop_command(unit, field, arguments, deadline):
    bus = "org.freedesktop.systemd1"
    # The fixture unit contains only the fixed prefix, a full lowercase hex ID and .service.
    path = "/org/freedesktop/systemd1/unit/" + unit.replace("-", "_2d").replace(".", "_2e")
    result = json.loads(run("busctl", "--system", "--json=short", "get-property", bus, path, f"{bus}.Service", field,
                            timeout=min(10, remaining(deadline))))
    check(result.get("type") == "a(sasasttttuii)" and isinstance(result.get("data"), list)
          and len(result["data"]) == 1, "Expected one typed owner-loss unit command")
    command, = result["data"]
    check(len(command) == 10 and command[:3] == [ADAPTER, list(arguments), []], "Owner-loss unit command changed")
    return command[3:]


def await_stop_post(unit, owner, invocation, arguments, deadline):
    while True:
        state = stop_unit_state(unit, deadline)
        _, started, _, finished, handler, code, status = stop_command(unit, "ExecStopPostEx", arguments, deadline)
        if finished or code:
            check(handler > 1 and handler != owner and 0 < started <= finished and (code, status) == (1, 0),
                  "Expected successful completion of the exact post-stop handler")
            if state["SubState"] == "failed":
                check(state["ActiveState"] == "failed" and state["Result"] == "signal"
                      and state["MainPID"] == state["ControlPID"] == "0" and state["ExecMainPID"] == str(owner)
                      and state["ExecMainCode"] == "2" and state["ExecMainStatus"] == "9",
                      "The original main process must be the one that failed by signal")
                output = run("journalctl", "--quiet", "--no-pager", "--output=cat", f"_SYSTEMD_UNIT={unit}",
                             f"_SYSTEMD_INVOCATION_ID={invocation}", f"_PID={handler}",
                             timeout=min(10, remaining(deadline)))
                if output:
                    check(output == STOP_MESSAGE, "Post-stop did not report the exact init exit")
                    return
        time.sleep(min(0.1, remaining(deadline)))


def peer_stamp(sibling, network, deadline):
    record, = json.loads(podman("inspect", "--type=container", sibling, timeout=min(10, remaining(deadline))))
    state = record["State"]
    networks = record["NetworkSettings"]["Networks"]
    pid = state["Pid"]
    check(record["Id"] == sibling and state["Running"] is True and pid > 1
          and set(networks) == {network}, "Expected the original ordinary bridge peer")
    address = ipaddress.IPv4Address(networks[network]["IPAddress"])
    check(address.is_private and not address.is_loopback and not address.is_unspecified,
          "Expected the isolated bridge peer address")
    proc = Path(f"/proc/{pid}")
    return pid, state["StartedAt"], identity(proc), identity(proc / "ns/net"), (proc / "cgroup").read_text(), str(address)


def signal_original_owner(owner_fd, owner_proc, owner_directory, poll, deadline):
    check(identity(owner_proc) == owner_directory and (owner_proc / "exe").samefile(ADAPTER),
          "Held owner no longer matches the original trusted owner")
    check(not poll.poll(0), "A held process exited before owner loss")
    check(remaining(deadline) > 30, "Insufficient time to observe the bounded stop-post")
    signal.pidfd_send_signal(owner_fd, signal.SIGKILL)


def owner_loss(subject, boot, nonce, parent, program, unit, attempt, result, *,
               installed_unit=False, egress_evidence=None, acquisition=None, predecessor=None,
               sibling=None):
    assignment = staged_assignment(subject)
    network = assignment["network"]
    if egress_evidence is None:
        check(assignment["rule"] == {"mode": "block", "sites": []}, "Expected the restrictive sleeper assignment")
    else:
        check(assignment["rule"] == {"mode": "limit", "sites": [EGRESS_GATEWAY]},
              "Expected the address-rule assignment")
    sibling_address = ("--ip=198.18.138.4",) if egress_evidence is not None else ()
    if sibling is None:
        sibling = podman("run", "-d", "--pull=never", f"--network={network}", *sibling_address, "--cap-drop=ALL",
                         "--security-opt=no-new-privileges", "--restart=no", IMAGE, "python", "-c",
                         bridge_program(["0.0.0.0"], f"serve({EGRESS_PORT})"), timeout=10)
    check(re.fullmatch("[0-9a-f]{64}", sibling) and sibling != subject, "Expected a distinct full sibling ID")
    peer_deadline = time.monotonic() + 10
    peer = peer_stamp(sibling, network, peer_deadline)

    def reply():
        return request(peer[-1], socket.SOCK_STREAM, EGRESS_PORT, client_hello()) == "reply"

    while not reply():
        time.sleep(min(0.05, remaining(peer_deadline)))
    start = (ADAPTER, STOP_START, boot, subject)
    post = (ADAPTER, STOP_POST, boot, subject)
    # The subject's existing 140-second sleep cannot finish naturally in this trial window.
    deadline = time.monotonic() + 100
    if installed_unit:
        run("systemctl", "start", unit, timeout=min(10, remaining(deadline)))
    else:
        run("systemd-run", f"--unit={unit}", "--property=Type=exec", "--property=ExitType=main",
            "--property=RemainAfterExit=no", "--property=Restart=no", "--property=Delegate=no",
            "--property=KillMode=control-group", "--property=KillSignal=SIGTERM", "--property=FinalKillSignal=SIGKILL",
            "--property=SendSIGKILL=yes", "--property=SendSIGHUP=no", "--property=TimeoutStopSec=30s",
            f"--property=ExecStopPost={' '.join(post)}", *start, timeout=min(10, remaining(deadline)))
    owner = wait_result(unit, result, deadline=deadline, live=True, predecessor=predecessor)
    completion = verify_records(subject, boot, owner, attempt, result, program,
                                stop_on_owner_death=True, acquisition=acquisition, predecessor=predecessor)
    # Give the live workload a separate observation window after launch.
    # Systemd still bounds the stop-post action itself.
    deadline = time.monotonic() + 70
    receipt = completion["receipt"]
    init = receipt["process"][0]
    peer_pid, _, _, peer_net, peer_cgroup, _ = peer
    owner_proc = Path(f"/proc/{owner}")
    controller = json.loads(attempt.read_bytes())["controller"]
    invocation = controller["invocation"]
    check(owner > 1 and len({owner, init, peer_pid}) == 3 and re.fullmatch("[0-9a-f]{32}", invocation)
          and invocation != "0" * 32 and controller["owner"] == {"pid": owner, "directory": identity(owner_proc)}
          and (owner_proc / "exe").samefile(ADAPTER), "Expected the exact trusted owner")
    check(peer_net != receipt["network"] and peer_cgroup.startswith("0::/") and unit not in peer_cgroup
          and parent not in peer_cgroup, "The sibling must be outside both controlled cgroups")
    guard_parent = identity(CGROUP / parent)
    if egress_evidence is not None:
        verify_bridge_egress(subject, nonce, deadline, *egress_evidence)
    evidence = launch_evidence(nonce)

    def execute(*args):
        return run(*args, timeout=min(10, remaining(deadline)))

    with ExitStack() as held:
        processes = []
        poll = select.poll()
        for pid in (owner, init, peer_pid):
            handle = os.pidfd_open(pid)
            held.callback(os.close, handle)
            processes.append(handle)
            poll.register(handle, select.POLLIN)
        owner_fd, init_fd, peer_fd = processes
        descriptor, endpoint = held.enter_context(pin_endpoint())
        state = stop_unit_state(unit, deadline)
        check(state["MainPID"] == state["ExecMainPID"] == str(owner) and state["ControlPID"] == "0"
              and state["SubState"] == "running" and state["ActiveState"] == "active"
              and state["InvocationID"] == invocation, "Expected the original live owner invocation")
        check(stop_command(unit, "ExecStartEx", start, deadline)[4] == owner,
              "Recorded service start did not name the live owner")
        check(stop_command(unit, "ExecStopPostEx", post, deadline) == [0] * 7,
              "The post-stop handler already ran")
        verify_released_locks(subject, min(deadline, time.monotonic() + 10))
        verify_monitor(unit, receipt, owner=owner)
        verify_child(subject, parent, receipt, program, deadline=deadline, started_at=completion["started_at"])
        check(identity(Path(f"/proc/{init}/ns/pid")) == receipt["pid_namespace"]
              and receipt["pid_namespace"] != identity(Path("/proc/self/ns/pid"))
              and verify_remote(descriptor, endpoint, subject, init, deadline)["StartedAt"] == completion["started_at"]
              and pinned(parent, nonce, execute=execute) == program,
              "Original guarded init or owner changed before the loss")
        signal_original_owner(owner_fd, owner_proc, controller["owner"]["directory"], poll, deadline)
        await_stop_post(unit, owner, invocation, post, deadline)
        exits = dict(poll.poll(0))
        check(exits.get(owner_fd, 0) & select.POLLIN and exits.get(init_fd, 0) & select.POLLIN and peer_fd not in exits,
              "Expected exits of only the original owner and private init")
        check(peer_stamp(sibling, network, deadline) == peer and reply() and peer_fd not in dict(poll.poll(0)),
              "Sibling process or bridge reply changed after owner loss")
        check(identity(SOCKET) == endpoint and identity(CGROUP / parent) == guard_parent
              and pinned(parent, nonce, execute=execute) == program and launch_evidence(nonce) == evidence,
              "Owner loss changed the guard, original records or runtime endpoint")
    remaining(deadline)
    print("PASS verified Podman post-stop targeted the original private init and preserved the guard and sibling")
    return sibling


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--installed-status", action="store_true", help="compare installed public reads")
    restart = parser.add_mutually_exclusive_group()
    restart.add_argument("--guard-window", action="store_true", help="test terminal private observation loss")
    restart.add_argument("--inventory-restart", action="store_true", help="test an installed inventory reconnect")
    restart.add_argument("--engine-restart", action="store_true", help="test replacement of the rootful Podman API socket")
    restart.add_argument("--natural-exit", action="store_true", help="observe natural exit of the supervised init")
    restart.add_argument("--managed-lifetime", action="store_true", help="observe the service lifetime of the managed init")
    restart.add_argument("--managed-owner-loss", action="store_true", help="observe exact post-stop after managed owner loss")
    restart.add_argument("--bridge-egress", action="store_true", help="test the supervised init's first TCP attempts")
    parser.add_argument("--check-activity", action="store_true", help="compare scoped Activity across natural exit")
    args = parser.parse_args()
    if args.guard_window and not args.installed_status:
        parser.error("--guard-window requires --installed-status")
    if args.inventory_restart and not args.installed_status:
        parser.error("--inventory-restart requires --installed-status")
    if args.engine_restart and not args.installed_status:
        parser.error("--engine-restart requires --installed-status")
    if args.natural_exit and not args.installed_status:
        parser.error("--natural-exit requires --installed-status")
    if args.managed_lifetime and not args.installed_status:
        parser.error("--managed-lifetime requires --installed-status")
    if args.check_activity and not args.natural_exit:
        parser.error("--check-activity requires --natural-exit")
    require_guest()
    if args.managed_owner_loss:
        version = run("systemctl", "--version", timeout=UNIT_TIMEOUT).split("\n", 1)[0].split()
        check(version[:2] == ["systemd", "257"], "Owner-loss fixture requires systemd 257")
    with ExitStack() as resources:
        run_fixture(args, resources)


def run_fixture(args, resources):
    if args.engine_restart:
        require_podman_units()
    pid = daemon_pid() if args.installed_status else None
    os.umask(0o077)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    nonce = secrets.token_hex(16)
    parent = f"palladium{nonce}.slice"
    receiver_counts = None

    def start_receivers(network):
        nonlocal receiver_counts
        receiver_counts = resources.enter_context(bridge_receivers(network, nonce))

    subject = prepare(nonce, parent, start_receivers=start_receivers if args.bridge_egress else None)
    target = staged_target(subject) if pid is not None else None
    attempt = RESTORE / f"{subject}.attempt"
    result = RESTORE / f"{subject}.podman-result"
    run(ADAPTER, "podman-install-guard", boot, subject)
    program = pinned(parent, nonce)
    if not (args.natural_exit or args.managed_lifetime or args.managed_owner_loss):
        run(ADAPTER, "podman-observe-init", subject, refused=True)
        run(ADAPTER, "arm", subject, refused=True)
        run(ADAPTER, "podman-supervised-start", boot, subject, refused=True)
    check(not os.path.lexists(attempt) and not os.path.lexists(result)
          and set(STAGED.iterdir()) == {STAGED / f"{subject}.json"}
          and "populated 0" in (CGROUP / parent / "cgroup.events").read_text().splitlines(),
          "Direct request changed the stopped fixture")
    unit = f"palladium-podman-{subject}.service"
    if args.managed_owner_loss:
        owner_loss(subject, boot, nonce, parent, program, unit, attempt, result)
        return
    if receiver_counts is not None:
        receiver_before = receiver_counts()
        guard_before = tcp_guard_counts(nonce)
        check(receiver_before == guard_before == (0, 0), "Stopped subject already has TCP counts")
    requested_at = time.monotonic()
    inventory_deadline = requested_at + 120
    action = "podman-managed-start" if args.managed_lifetime else "podman-supervised-start"
    run("systemd-run", f"--unit={unit}", "--property=Type=exec", "--property=RemainAfterExit=yes",
        "--property=Delegate=no", "--property=Restart=no", ADAPTER, action, boot, subject)
    if args.managed_lifetime:
        owner = wait_result(unit, result, deadline=inventory_deadline, live=True)
        completion = verify_records(subject, boot, owner, attempt, result, program)
        public = wait_inventory(lambda: public_sample(pid, target, inventory_deadline), inventory_deadline)
        natural_exit(pid, subject, target, public, requested_at + 200, completion, program, owner=owner)
        print("PASS managed Podman service stayed live with the original init and completed after its natural exit")
        return
    owner = wait_result(unit, result)
    completion = verify_records(subject, boot, owner, attempt, result, program)
    receipt = completion["receipt"]
    baseline = launch_evidence(nonce) if args.guard_window else None
    original = (digest(attempt), digest(result))
    verify_monitor(unit, receipt)
    verify_child(subject, parent, receipt, program, started_at=completion["started_at"])
    public = wait_public_sample(pid, target) if pid is not None else None
    observed = run(ADAPTER, "podman-observe-init", subject)
    check(observed.startswith("init_guard_observed "), "Expected a positive live init snapshot")
    if pid is not None:
        check(public_sample(pid, target) == public, "Public view changed during private observation")
    check(original == (digest(attempt), digest(result)), "Observation modified the supervised records")
    if receiver_counts is not None:
        verify_bridge_egress(subject, nonce, inventory_deadline, receiver_counts, receiver_before, guard_before)
        verify_monitor(unit, receipt)
        verify_child(subject, parent, receipt, program, started_at=completion["started_at"])
        check(observe_guard(subject, inventory_deadline) and pinned(parent, nonce) == program
              and original == (digest(attempt), digest(result)), "Bridge traffic changed the supervised guard or records")
        if pid is not None:
            check(public_sample(pid, target, inventory_deadline) == public, "Bridge traffic changed the public incarnation")
        print("PASS supervised Podman TCP denial reached the guard but not the peer, and the gateway echoed")
        return
    if args.natural_exit:
        natural_exit(pid, subject, target, public, requested_at + 200, completion, program,
                     check_activity=args.check_activity)
        if args.check_activity:
            print("PASS scoped Activity and journal preserved all non-network records across natural exit")
        print("PASS natural Podman exit invalidated the live incarnation and kept the empty parent guard and records")
        return
    run(ADAPTER, "arm", subject, refused=True)
    run(ADAPTER, "podman-install-guard", boot, subject, refused=True)
    run(ADAPTER, "podman-supervised-start", boot, subject, refused=True)
    check(original == (digest(attempt), digest(result)) and pinned(parent, nonce) == program,
          "Duplicate requests changed the records or guard")
    verify_records(subject, boot, owner, attempt, result, program)
    verify_child(subject, parent, receipt, program, started_at=completion["started_at"])

    if args.guard_window:
        guard_window(pid, subject, target, public, inventory_deadline, receipt, program, baseline)
        print("PASS private observation stayed closed after guard evidence returned, effective child hook retained")
        return

    if args.engine_restart:
        evidence = launch_evidence(nonce)

        def verify(deadline):
            def execute(*command):
                return run(*command, timeout=min(10, remaining(deadline)))

            verify_monitor(unit, receipt)
            verify_child(subject, parent, receipt, program, deadline=deadline)
            check(pinned(parent, nonce, execute=execute) == program and launch_evidence(nonce) == evidence,
                  "Podman API restart changed private evidence or the original guard")

        engine_cycle(pid, subject, target, public, inventory_deadline, receipt["process"][0], verify)
        print("PASS Podman API replacement kept the watcher and guarded init, renewed public identity,"
              " and refused private observation")
        return

    with missing_pin(nonce):
        if pid is not None:
            check(public_sample(pid, target) == public, "Public view changed when the guard pin became unavailable")
        observation = subprocess.run(
            [ADAPTER, "podman-observe-init", subject], env=ENV, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=180,
        )
        check(observation.returncode == 1 and not observation.stdout
              and "guard_unverified" in observation.stderr,
              "Missing guard pin did not produce an unverified observation")
        if pid is not None:
            check(public_sample(pid, target) == public, "Public view changed while private evidence was unavailable")
        verify_child(subject, parent, receipt, program)
    check(run(ADAPTER, "podman-observe-init", subject).startswith("init_guard_observed ")
          and original == (digest(attempt), digest(result)) and pinned(parent, nonce) == program,
          "Observing the missing pin changed the guard or supervised records")
    if pid is not None:
        check(public_sample(pid, target) == public, "Public view changed after private evidence was restored")
        print("PASS installed workload stayed unsupported with coherent revisions across private guard observations")
    if args.inventory_restart:
        def observe(deadline):
            def execute(*command):
                return run(*command, timeout=min(10, remaining(deadline)))

            check(execute(ADAPTER, "podman-observe-init", subject).startswith("init_guard_observed ")
                  and pinned(parent, nonce, execute=execute) == program
                  and original == (digest(attempt), digest(result)),
                  "Inventory restart changed the private init or guard observation")

        inventory_cycle(pid, subject, target, public, inventory_deadline, observe)
        print("PASS installed inventory reconnect invalidated the old reference with the same private init and guard")
    print("PASS supervised Podman first start, live init observation, missing pin refusal and effective guard")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        raise SystemExit("Podman fixture prerequisites or evidence unavailable") from None
