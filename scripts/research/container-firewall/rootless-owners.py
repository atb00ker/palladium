"""Verify two real rootless Podman stores and guards in the disposable guest."""

import argparse
import json
import os
import pwd
import secrets
import stat
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

from measure import CLIENT as ADR_CLIENT
from measure import IMAGE, default_network, delta
from traffic import ADDRESSES

PORT = 29141
CLIENT = ADR_CLIENT.replace("27131", str(PORT))
WRAPPER = "/usr/lib/palladium/palladium-rootless"
GUARD = "/usr/lib/palladium/egress.o"
ROOT = Path("/run/palladium-rootless")
PIN_ROOT = Path("/sys/fs/bpf/palladium")
NS = "pd137owners"
LINK = "pdroute"
TABLE = "pd137owners"
UNIT = "pd137-owners-receiver.service"
NAME = "pd137-shared"
CONTROL = "pd137-unguarded-control"
SECOND = "pd137owner"
SECOND_UID = 1137


def result(*args, data=None, stdin=None, timeout=60):
    return subprocess.run(
        args,
        check=False,
        capture_output=True,
        text=True,
        input=data,
        stdin=stdin,
        timeout=timeout,
    )


def run(*args, data=None, stdin=None, timeout=60):
    proc = result(*args, data=data, stdin=stdin, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(
            f"{' '.join(args[:5])} returned {proc.returncode}: {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_until(predicate, message):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.2)
    raise RuntimeError(message)


def user(account, *args):
    runtime = f"/run/user/{account.pw_uid}"
    return (
        "runuser",
        "-u",
        account.pw_name,
        "--",
        "env",
        "-i",
        f"HOME={account.pw_dir}",
        f"USER={account.pw_name}",
        f"LOGNAME={account.pw_name}",
        "PATH=/usr/bin:/usr/sbin",
        f"XDG_RUNTIME_DIR={runtime}",
        f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus",
        *args,
    )


def user_run(account, *args, **kwargs):
    return run(*user(account, *args), **kwargs)


def podman(account, *args, **kwargs):
    return user_run(account, "podman", *args, **kwargs)


def unit_account(account, *args):
    return user_run(account, "systemctl", "--user", *args)


def owned_socket(path, uid):
    try:
        info = path.stat()
        return stat.S_ISSOCK(info.st_mode) and info.st_uid == uid
    except FileNotFoundError:
        return False


def runtime_socket(account):
    return Path(f"/run/user/{account.pw_uid}/podman/podman.sock")


def mappings(path, account):
    return [
        (int(first), int(first) + int(count))
        for name, first, count in (
            line.split(":") for line in Path(path).read_text().splitlines()
        )
        if name == account.pw_name
    ]


def assert_isolated_owners(first, second):
    for path in ("/etc/subuid", "/etc/subgid"):
        left, right = mappings(path, first), mappings(path, second)
        check(bool(left and right), f"Both accounts need subordinate IDs in {path}")
        check(
            all(a1 <= b0 or b1 <= a0 for a0, a1 in left for b0, b1 in right),
            f"Subordinate ID ranges overlap in {path}",
        )
        print(path, first.pw_uid, left, second.pw_uid, right, flush=True)
    socket_ids = []
    for account in (first, second):
        wait_until(
            lambda account=account: (
                result(
                    *user(account, "systemctl", "--user", "is-system-running")
                ).stdout.strip()
                in {"running", "degraded"}
            ),
            f"user manager unavailable for UID {account.pw_uid}",
        )
        sock = runtime_socket(account)
        wait_until(
            lambda sock=sock, uid=account.pw_uid: owned_socket(sock, uid),
            f"Podman socket missing for {account.pw_uid}",
        )
        info = sock.stat()
        socket_ids.append((info.st_dev, info.st_ino))
        print("runtime", account.pw_uid, sock, socket_ids[-1], flush=True)
    check(socket_ids[0] != socket_ids[1], "The runtime sockets must be distinct")


def setup_receiver(stack):
    run("ip", "netns", "add", NS)
    stack.callback(run, "ip", "netns", "del", NS)
    run(
        "ip", "link", "add", LINK, "type", "veth", "peer", "name", "pdsink", "netns", NS
    )
    stack.callback(run, "ip", "link", "del", LINK)
    run("ip", "link", "set", LINK, "up")
    for link in ("lo", "pdsink"):
        run("ip", "-n", NS, "link", "set", link, "up")
    for gateway, target in zip(
        ("10.211.0.1/24", "198.51.100.1/24", "fdab::1/64", "2001:db8::1/64"),
        ("10.211.0.2/24", "198.51.100.2/24", "fdab::2/64", "2001:db8::2/64"),
        strict=True,
    ):
        extra = ("nodad",) if ":" in gateway else ()
        run("ip", "addr", "add", gateway, "dev", LINK, *extra)
        run("ip", "-n", NS, "addr", "add", target, "dev", "pdsink", *extra)
    run("ip", "-n", NS, "route", "add", "default", "via", "10.211.0.1")
    run("ip", "-n", NS, "-6", "route", "add", "default", "via", "fdab::1")
    lines = [
        f"create table inet {TABLE}",
        f"add chain inet {TABLE} input {{ type filter hook input priority -99; }}",
    ]
    for side in range(2):
        for index, address in enumerate(ADDRESSES):
            family = "ip6" if ":" in address else "ip"
            for step, transport in enumerate(("tcp", "udp")):
                counter = f"probe{side * 8 + index * 2 + step}"
                lines.append(f"add counter inet {TABLE} {counter}")
                lines.append(
                    f"add rule inet {TABLE} input {family} daddr {address} {transport} dport {PORT + side} counter name {counter}"
                )
    run("ip", "netns", "exec", NS, "nft", "-f", "-", data="\n".join(lines) + "\n")
    run(
        "systemd-run",
        f"--unit={UNIT}",
        "--collect",
        "ip",
        "netns",
        "exec",
        NS,
        "python3",
        "-u",
        "-c",
        CLIENT,
        "serve",
    )
    stack.callback(run, "systemctl", "stop", UNIT)
    wait_until(
        lambda: "ready" in run("journalctl", "--no-pager", "-q", "-u", UNIT, "-n", "5"),
        "Receiver listeners did not become ready",
    )


def administer(action, account, container):
    return run(WRAPPER, action, str(account.pw_uid), container)


def shutdown_broker(unit, endpoint):
    run("systemctl", "stop", unit)
    endpoint.unlink(missing_ok=True)


def setup_broker(stack, account):
    unit = f"pd137-owners-broker-{account.pw_uid}.service"
    endpoint = ROOT / f"{account.pw_uid}.sock"
    run(
        "systemd-run",
        f"--unit={unit}",
        "--collect",
        WRAPPER,
        "serve",
        str(account.pw_uid),
    )
    stack.callback(shutdown_broker, unit, endpoint)
    wait_until(
        lambda: owned_socket(endpoint, 0),
        f"Root broker for {account.pw_uid} did not become ready",
    )
    print(
        "root broker",
        account.pw_uid,
        int(run("systemctl", "show", unit, "-p", "MainPID", "--value")),
        flush=True,
    )


def load_image(first, second):
    check(
        podman(first, "image", "inspect", "--format={{.Id}}", IMAGE) == IMAGE,
        "First image does not match the ADR fixture",
    )
    with subprocess.Popen(
        user(first, "podman", "save", "--format=docker-archive", IMAGE),
        stdout=subprocess.PIPE,
    ) as archive:
        podman(second, "load", stdin=archive.stdout, timeout=180)
        check(archive.wait(timeout=45) == 0, "Could not stream the existing image")
    for account in (first, second):
        output = podman(
            account,
            "--remote",
            "--url",
            f"unix://{runtime_socket(account)}",
            "image",
            "inspect",
            "--format={{.Id}}",
            IMAGE,
        )
        check(
            output == IMAGE,
            f"UID {account.pw_uid} does not expose the pinned image on its runtime socket",
        )
    print("same pinned image over both runtime sockets", IMAGE, flush=True)


def counters(side):
    items = json.loads(
        run("ip", "netns", "exec", NS, "nft", "-j", "list", "counters", "inet", TABLE)
    )["nftables"]
    values = {
        row["counter"]["name"]: row["counter"]["packets"]
        for row in items
        if "counter" in row
    }
    return [values[f"probe{side * 8 + index}"] for index in range(8)]


def guard_counts(nonce):
    items = json.loads(
        run("bpftool", "-j", "map", "dump", "pinned", str(PIN_ROOT / nonce / "counts"))
    )
    check(
        [item["formatted"]["key"] for item in items] == list(range(8)),
        "Unexpected guard counter shape",
    )
    return [item["formatted"]["value"] for item in items]


def create_assignment(stack, account, side):
    check(
        result(*user(account, "podman", "container", "exists", NAME)).returncode == 1,
        "Reserved fixture name already exists",
    )
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    unit_account(account, "start", unit)
    stack.callback(unit_account, account, "stop", unit)
    group = unit_account(account, "show", unit, "-p", "ControlGroup", "--value")
    check(
        f"/user-{account.pw_uid}.slice/user@{account.pw_uid}.service/" in group
        and group.endswith("/" + unit),
        f"Unexpected cgroup for UID {account.pw_uid}: {group}",
    )
    container = podman(
        account,
        "create",
        f"--runtime={WRAPPER}",
        "--cgroups=no-conmon",
        "--pull=never",
        "--ipc=private",
        "--restart=no",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--network={default_network('pasta')}",
        f"--cgroup-parent={unit}",
        f"--name={NAME}",
        IMAGE,
        "python",
        "-c",
        CLIENT,
        str(side),
    )
    assignment = ROOT / "assignments" / f"{account.pw_uid}-{container}.json"
    record = {
        "engine": "podman",
        "owner_uid": account.pw_uid,
        "home": account.pw_dir,
        "target": {"kind": "container", "id": container},
        "container_id": container,
        "nonce": list(bytes.fromhex(nonce)),
        "generation": 1,
        "rule": {"mode": "limit", "sites": ADDRESSES[side::2]},
    }
    installed = False

    def cleanup():
        podman(account, "rm", "-f", container)
        if assignment.exists():
            administer("disarm", account, container)
            if installed:
                administer("retire", account, container)
            assignment.unlink()

    stack.callback(cleanup)
    with os.fdopen(
        os.open(assignment, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
    ) as out:
        json.dump(record, out)
    administer("install", account, container)
    installed = True
    print("assignment", account.pw_uid, NAME, container, group, flush=True)
    return account, side, container, nonce


def wrong_owner_connection(account, uid):
    client = """
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
    peer.settimeout(4)
    peer.connect(sys.argv[1])
    assert peer.recv(64) == b"", "A different owner's broker sent a response"
"""
    user_run(account, "python3", "-c", client, str(ROOT / f"{uid}.sock"))
    print(
        "cross-owner broker promptly refused UID",
        account.pw_uid,
        "for owner",
        uid,
        flush=True,
    )


def reject_unarmed(instance, other):
    account, side, container, nonce = instance
    _, other_side, _, other_nonce = other
    before = (
        counters(side),
        counters(other_side),
        guard_counts(nonce),
        guard_counts(other_nonce),
    )
    command = result(*user(account, "podman", "start", "-a", container), timeout=45)
    after = (
        counters(side),
        counters(other_side),
        guard_counts(nonce),
        guard_counts(other_nonce),
    )
    check(
        command.returncode != 0 and not command.stdout.strip() and before == after,
        "A same-name unarmed container started while only the other owner was armed",
    )
    print(
        "same-name unarmed launch refused for",
        account.pw_uid,
        "while UID",
        other[0].pw_uid,
        "was armed",
        flush=True,
    )


def launch(instance, other):
    account, side, container, nonce = instance
    _, other_side, _, other_nonce = other
    before = counters(side), guard_counts(nonce)
    foreign = counters(other_side), guard_counts(other_nonce)
    reply = json.loads(podman(account, "start", "-a", container))
    seen = delta(counters(side), before[0])
    counted = delta(guard_counts(nonce), before[1])
    check(
        foreign == (counters(other_side), guard_counts(other_nonce)),
        "A launch changed the other owner's counters",
    )
    check(
        min(counted) > 0,
        f"Missing expected guard actions for UID {account.pw_uid}: {counted}",
    )
    for index, address in enumerate(ADDRESSES):
        packets = seen[index * 2 : index * 2 + 2]
        if index % 2 == side:
            check(
                min(packets) > 0 and reply[address] == ["reply", "reply"],
                f"Missing allowed traffic to {address}",
            )
        else:
            check(
                packets == [0, 0] and reply[address] == ["timeout", 1],
                f"Denied traffic reached {address}",
            )
    print(
        "first start",
        account.pw_uid,
        json.dumps(reply),
        "guard",
        counted,
        "receiver",
        seen,
        flush=True,
    )


def unrelated(instances):
    before = [guard_counts(instance[3]) for instance in instances]
    for account, side, _, _ in instances:
        reply = json.loads(user_run(account, "python3", "-c", CLIENT, str(side)))
        check(
            all(value == ["reply", "reply"] for value in reply.values()),
            f"Host traffic changed for UID {account.pw_uid}",
        )
        print(
            "ordinary host process",
            account.pw_uid,
            "reached all eight TCP/UDP endpoints",
            flush=True,
        )
    account = instances[0][0]
    check(
        result(*user(account, "podman", "container", "exists", CONTROL)).returncode
        == 1,
        "Control name already exists",
    )
    reply = json.loads(
        podman(
            account,
            "run",
            "--rm",
            "--pull=never",
            f"--name={CONTROL}",
            f"--network={default_network('pasta')}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            IMAGE,
            "python",
            "-c",
            CLIENT,
            "0",
        )
    )
    check(
        all(value == ["reply", "reply"] for value in reply.values()),
        "Unmanaged rootless container lost access",
    )
    check(
        before == [guard_counts(instance[3]) for instance in instances],
        "Unrelated traffic entered a guarded cgroup",
    )
    print(
        "unrelated rootless container reached all endpoints outside both guards",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", required=True, action="store_true")
    parser.add_argument(
        "--owner", required=True, help="existing ordinary account with the ADR image"
    )
    parser.add_argument(
        "--wrapper", type=Path, required=True, help="built palladium-rootless binary"
    )
    parser.add_argument(
        "--guard", type=Path, required=True, help="built shared egress.o"
    )
    args = parser.parse_args()
    wrapper, guard = args.wrapper.resolve(), args.guard.resolve()
    check(
        wrapper.is_file() and guard.is_file(),
        "The adapter and guard object must already be built",
    )
    check(
        os.geteuid() == 0 and run("systemd-detect-virt", "--vm") == "qemu",
        "Use the prepared disposable guest",
    )
    # Both owners need to be able to enter the inherited working directory.
    os.chdir("/")
    first = pwd.getpwnam(args.owner)
    check(
        first.pw_uid != 0 and Path(first.pw_dir).parent == Path("/home"),
        "Select an ordinary /home account",
    )
    check(
        owned_socket(runtime_socket(first), first.pw_uid),
        "The existing owner's Podman socket must be active",
    )
    versions = podman(
        first, "info", "--format={{.Host.CgroupsVersion}} {{.Host.CgroupManager}}"
    )
    check(
        versions == "v2 systemd", f"Unexpected runtime cgroup configuration: {versions}"
    )
    for candidate in (
        ("getent", "passwd", SECOND),
        ("getent", "passwd", str(SECOND_UID)),
        ("getent", "group", SECOND),
        ("getent", "group", str(SECOND_UID)),
        ("ip", "link", "show", LINK),
    ):
        check(
            result(*candidate).returncode != 0,
            f"A fixture resource is already present: {candidate[-1]}",
        )
    for path in (ROOT, PIN_ROOT, Path(WRAPPER), Path(GUARD), Path(f"/home/{SECOND}")):
        check(
            not (path.exists() or path.is_symlink()),
            f"Fixture path already exists: {path}",
        )

    def baseline():
        workloads = sorted(
            podman(
                first, "ps", "--all", "--format={{.ID}} {{.Names}} {{.State}}"
            ).splitlines()
        )
        docker = unit_account(
            first, "show", "-p", "ActiveState", "--value", "docker.service"
        )
        return workloads, docker

    before = baseline()

    def verify_baseline():
        check(
            baseline() == before, "Existing Podman workloads or Docker service changed"
        )
        print("Existing Podman workloads and Docker service preserved", flush=True)

    with ExitStack() as stack:
        stack.callback(verify_baseline)
        run(
            "useradd",
            "--create-home",
            "--user-group",
            "--uid",
            str(SECOND_UID),
            "--shell",
            "/bin/bash",
            SECOND,
        )
        stack.callback(run, "userdel", "-r", SECOND)
        second = pwd.getpwnam(SECOND)
        run("loginctl", "enable-linger", SECOND)
        stack.callback(run, "loginctl", "disable-linger", SECOND)
        run("systemctl", "start", f"user@{SECOND_UID}.service")
        stack.callback(run, "systemctl", "stop", f"user@{SECOND_UID}.service")
        unit_account(second, "start", "podman.socket")
        assert_isolated_owners(first, second)
        load_image(first, second)

        library = Path(WRAPPER).parent
        if not library.exists():
            library.mkdir(0o755)
            stack.callback(library.rmdir)
        for source, target, mode in ((wrapper, WRAPPER, "755"), (guard, GUARD, "644")):
            run("install", "-m", mode, str(source), target)
            stack.callback(Path(target).unlink)
        for directory, mode in (
            (ROOT, 0o755),
            (ROOT / "assignments", 0o700),
            (PIN_ROOT, 0o700),
        ):
            directory.mkdir(mode)
            stack.callback(directory.rmdir)

        setup_receiver(stack)
        for account in (first, second):
            setup_broker(stack, account)
        wrong_owner_connection(second, first.pw_uid)
        wrong_owner_connection(first, second.pw_uid)

        left = create_assignment(stack, first, 0)
        right = create_assignment(stack, second, 1)
        unrelated((left, right))
        for instance, other in ((left, right), (right, left)):
            account, _, container, _ = instance
            administer("arm", account, container)
            reject_unarmed(other, instance)
            launch(instance, other)

    print(
        "PASS two distinct rootless Podman owners with opposite first-send dual-stack rules",
        flush=True,
    )


if __name__ == "__main__":
    main()
