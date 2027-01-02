"""Verify two real rootless stores and guards in the disposable guest."""

import argparse
import json
import os
import pwd
import secrets
import shutil
import stat
import subprocess
import sys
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
DOCKER_UNIT = "pd137-owners-docker.service"
DOCKER_RUNTIME = "pd137-gate"
DOCKER_NETWORK = "pd137owners"
DOCKER_STATE = "pd137-owners-rootlesskit"
MISSING_APPROVAL = (
    "Palladium admission: The host assignment or one-use approval is missing or stale."
)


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


def engine_command(account, engine):
    if engine == "docker":
        return user(
            account, "docker", "--host", f"unix://{runtime_socket(account, engine)}"
        )
    return user(account, "podman")


def engine_run(account, engine, *args, **kwargs):
    return run(*engine_command(account, engine), *args, **kwargs)


def require_unused_name(account, engine, name):
    if engine == "docker":
        names = engine_run(account, engine, "ps", "--all", "--format={{.Names}}")
        unused = name not in names.splitlines()
    else:
        unused = (
            result(
                *engine_command(account, engine), "container", "exists", name
            ).returncode
            == 1
        )
    check(unused, f"Reserved fixture name already exists: {name}")


def network(engine):
    return DOCKER_NETWORK if engine == "docker" else default_network("pasta")


def unit_account(account, *args):
    return user_run(account, "systemctl", "--user", *args)


def owned_socket(path, uid):
    try:
        info = path.stat()
        return stat.S_ISSOCK(info.st_mode) and info.st_uid == uid
    except FileNotFoundError:
        return False


def runtime_socket(account, engine="podman"):
    relative = "docker.sock" if engine == "docker" else "podman/podman.sock"
    return Path(f"/run/user/{account.pw_uid}/{relative}")


def mappings(path, account):
    return [
        (int(first), int(first) + int(count))
        for name, first, count in (
            line.split(":") for line in Path(path).read_text().splitlines()
        )
        if name == account.pw_name
    ]


def assert_isolated_owners(first, second, engine):
    for account in (first, second):
        check_user_manager(account)
    socket_ids = []
    for account in (first, second):
        sock = runtime_socket(account, engine)
        wait_until(
            lambda sock=sock, uid=account.pw_uid: owned_socket(sock, uid),
            f"{engine} socket missing for {account.pw_uid}",
        )
        info = sock.stat()
        socket_ids.append((info.st_dev, info.st_ino))
        print("runtime", account.pw_uid, sock, socket_ids[-1], flush=True)
    check(socket_ids[0] != socket_ids[1], "The runtime sockets must be distinct")


def check_user_manager(account):
    wait_until(
        lambda: (
            result(
                *user(account, "systemctl", "--user", "is-system-running")
            ).stdout.strip()
            in {"running", "degraded"}
        ),
        f"user manager unavailable for UID {account.pw_uid}",
    )


def assert_isolated_mappings(first, second):
    for path in ("/etc/subuid", "/etc/subgid"):
        left, right = mappings(path, first), mappings(path, second)
        check(bool(left and right), f"Both accounts need subordinate IDs in {path}")
        check(
            all(a1 <= b0 or b1 <= a0 for a0, a1 in left for b0, b1 in right),
            f"Subordinate ID ranges overlap in {path}",
        )
        print(path, first.pw_uid, left, second.pw_uid, right, flush=True)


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
        lambda: "ready" in run("journalctl", "--no-pager", "-q", "-o", "cat", "-u", UNIT, "-n", "5").splitlines(),
        "Receiver listeners did not become ready",
    )


def administer(action, account, container):
    return run(WRAPPER, action, str(account.pw_uid), container)


def shutdown_broker(unit, endpoint):
    run("systemctl", "stop", unit)
    endpoint.unlink(missing_ok=True)
    endpoint.with_suffix(".lock").unlink(missing_ok=True)


def broker_unit(account):
    return f"pd137-owners-broker-{account.pw_uid}.service"


def setup_broker(stack, account):
    unit = broker_unit(account)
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


def docker_info(account):
    return json.loads(engine_run(account, "docker", "info", "--format={{json .}}"))


def docker_state(account):
    return Path(f"/run/user/{account.pw_uid}/{DOCKER_STATE}")


def docker_data_root(account):
    return Path(account.pw_dir) / ".local/share/docker"


def create_docker_store(stack, account):
    data_root = docker_data_root(account)
    home = Path(account.pw_dir)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    # Anchor root cleanup to the real parent. Create the leaf exclusively as
    # the runtime owner so an existing Docker store cannot be adopted.
    with ExitStack() as parents:
        fd = os.open(home.parent, flags)
        parents.callback(os.close, fd)
        path = home.parent
        for component in (home.name, ".local", "share"):
            path /= component
            try:
                fd = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                check(path != home, f"Missing owner home: {home}")
                user_run(account, "mkdir", "-m700", "--", str(path))
                fd = os.open(component, flags, dir_fd=fd)
            parents.callback(os.close, fd)
            check(os.fstat(fd).st_uid == account.pw_uid, f"Unexpected owner: {path}")
        user_run(account, "mkdir", "-m700", "--", str(data_root))
        store = os.stat(data_root.name, dir_fd=fd, follow_symlinks=False)
        check(
            stat.S_ISDIR(store.st_mode) and store.st_uid == account.pw_uid,
            f"Unexpected Docker store: {data_root}",
        )
        parent = os.dup(fd)
    stack.callback(os.close, parent)
    return data_root, parent, store


def setup_docker(stack, account, daemon, archive, side):
    # The verifier binds the conventional per-UID socket, exec and data paths.
    # The fresh store, daemon config and RootlessKit state are fixture-owned.
    runtime = Path(f"/run/user/{account.pw_uid}")
    paths = {
        runtime_socket(account, "docker"): stat.S_ISSOCK,
        runtime / "docker": stat.S_ISDIR,
        runtime / "docker.pid": stat.S_ISREG,
        docker_state(account): stat.S_ISDIR,
    }
    for path in paths:
        check(
            not (path.exists() or path.is_symlink()),
            f"Fixture path already exists: {path}",
        )
    home = Path(account.pw_dir)
    directory = Path(
        user_run(account, "mktemp", "-d", str(home / ".pd137-owners.XXXXXXXX"))
    )
    stack.callback(user_run, account, "rm", "-rf", "--", str(directory))
    data_root, parent, store = create_docker_store(stack, account)

    def cleanup():
        state = unit_account(
            account, "show", DOCKER_UNIT, "-p", "ActiveState", "--value"
        )
        if state not in {"inactive", ""}:
            unit_account(account, "stop", DOCKER_UNIT)
        current = os.stat(data_root.name, dir_fd=parent, follow_symlinks=False)
        check(
            stat.S_ISDIR(current.st_mode)
            and current.st_uid == account.pw_uid
            and os.path.samestat(store, current),
            f"Refuse to remove a changed Docker store: {data_root}",
        )
        shutil.rmtree(data_root.name, dir_fd=parent)
        for path, is_expected in paths.items():
            try:
                status = path.lstat()
            except FileNotFoundError:
                continue
            check(
                status.st_uid == account.pw_uid and is_expected(status.st_mode),
                f"Unexpected leftover fixture path: {path}",
            )
            if stat.S_ISDIR(status.st_mode):
                shutil.rmtree(path)
            else:
                path.unlink()

    stack.callback(cleanup)
    config = directory / "daemon.json"
    user_run(account, "tee", str(config), data="{}\n")
    user_run(
        account,
        "systemd-run",
        "--user",
        f"--unit={DOCKER_UNIT}",
        "--collect",
        "--property=Delegate=yes",
        "--setenv=PATH=/usr/bin:/usr/sbin:/usr/local/bin",
        "--setenv=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns",
        "--setenv=DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS=--ipv6",
        f"--setenv=DOCKERD_ROOTLESS_ROOTLESSKIT_STATE_DIR={docker_state(account)}",
        str(daemon),
        f"--config-file={config}",
        f"--host=unix://{runtime_socket(account, 'docker')}",
        f"--exec-root={runtime / 'docker'}",
        f"--pidfile={runtime / 'docker.pid'}",
        f"--data-root={data_root}",
        f"--add-runtime={DOCKER_RUNTIME}={WRAPPER}",
        "--exec-opt=native.cgroupdriver=systemd",
        "--experimental",
        "--ip6tables=true",
    )
    sock = runtime_socket(account, "docker")

    def ready():
        if not owned_socket(sock, account.pw_uid):
            return False
        try:
            return result(*engine_command(account, "docker"), "info", timeout=5).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    wait_until(ready, f"Rootless Docker did not become ready for UID {account.pw_uid}")
    info = docker_info(account)
    check(
        info["CgroupDriver"] == "systemd"
        and info["CgroupVersion"] == "2"
        and "name=rootless" in info["SecurityOptions"]
        and info["DockerRootDir"] == str(data_root)
        and DOCKER_RUNTIME in info["Runtimes"],
        f"Unexpected dedicated rootless Docker configuration for UID {account.pw_uid}",
    )
    with archive.open("rb") as source:
        engine_run(account, "docker", "load", stdin=source, timeout=180)
    image = engine_run(account, "docker", "image", "inspect", "--format={{.Id}}", IMAGE)
    check(
        image == f"sha256:{IMAGE}",
        "Docker archive does not contain the ADR fixture image",
    )
    engine_run(
        account,
        "docker",
        "network",
        "create",
        "--ipv6",
        f"--subnet=172.{28 + side}.0.0/24",
        f"--subnet=fdff:{28 + side}::/64",
        DOCKER_NETWORK,
    )
    return info["ID"], info["DockerRootDir"]


def docker_receiver_routes(account):
    child = int((docker_state(account) / "child_pid").read_text())
    check(child > 1, "Invalid RootlessKit child PID")
    process = Path(f"/proc/{child}")
    service_group = unit_account(
        account, "show", DOCKER_UNIT, "-p", "ControlGroup", "--value"
    )
    groups = (process / "cgroup").read_text().splitlines()
    check(
        service_group.startswith(f"/user.slice/user-{account.pw_uid}.slice/")
        and any(
            line == f"0::{service_group}" or line.startswith(f"0::{service_group}/")
            for line in groups
        )
        and process.stat().st_uid == account.pw_uid,
        f"RootlessKit child is outside UID {account.pw_uid}'s temporary service",
    )
    namespace = (process / "ns/net").stat()
    host = Path("/proc/self/ns/net").stat()
    identity = namespace.st_dev, namespace.st_ino
    check(
        identity != (host.st_dev, host.st_ino),
        "Refuse to change initial network namespace",
    )
    for address in ADDRESSES:
        if ":" in address:
            run(
                "nsenter",
                "-t",
                str(child),
                "-n",
                "ip",
                "-6",
                "route",
                "replace",
                f"{address}/128",
                "via",
                "fd00::2",
                "dev",
                "tap0",
            )
    return identity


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


def create_assignment(stack, account, engine, side):
    require_unused_name(account, engine, NAME)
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
    runtime = (
        (f"--runtime={DOCKER_RUNTIME}",)
        if engine == "docker"
        else (f"--runtime={WRAPPER}", "--cgroups=no-conmon")
    )
    container = engine_run(
        account,
        engine,
        "create",
        *runtime,
        "--pull=never",
        "--ipc=private",
        "--restart=no",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--network={network(engine)}",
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
        "engine": engine,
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
        engine_run(account, engine, "rm", "-f", container)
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
        "broker closed the cross-owner probe without replying: peer UID",
        account.pw_uid,
        "broker owner UID",
        uid,
        flush=True,
    )


def broker_journal_boundary(account):
    unit = broker_unit(account)
    pid = int(run("systemctl", "show", unit, "-p", "MainPID", "--value"))
    check(pid > 0, f"Broker service is unavailable for UID {account.pw_uid}")
    run("journalctl", "--sync")
    latest = json.loads(
        run(
            "journalctl",
            "--boot",
            "--no-pager",
            "--lines=1",
            "--output=json",
            "--output-fields=__CURSOR",
        )
    )
    cursor = latest.get("__CURSOR")
    check(
        isinstance(cursor, str) and bool(cursor),
        "The current journal cursor is unavailable",
    )
    return unit, pid, cursor


def broker_messages(boundary):
    unit, pid, cursor = boundary
    lines = run(
        "journalctl",
        "--boot",
        "--no-pager",
        f"--after-cursor={cursor}",
        "--output=json",
        "--output-fields=MESSAGE",
        f"_SYSTEMD_UNIT={unit}",
        f"_PID={pid}",
    )
    return [json.loads(line).get("MESSAGE", "") for line in lines.splitlines()]


def fresh_approval_refusal(boundary):
    return MISSING_APPROVAL in broker_messages(boundary)


def report_admission_refusal(boundary):
    try:
        run("journalctl", "--sync")
        for message in broker_messages(boundary):
            if isinstance(message, str) and message.startswith("Palladium admission: "):
                print(message, file=sys.stderr, flush=True)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired):
        print("Could not read the selected broker journal", file=sys.stderr, flush=True)


def reject_unarmed(engine, instance, other):
    account, side, container, nonce = instance
    _, other_side, _, other_nonce = other
    before = (
        counters(side),
        counters(other_side),
        guard_counts(nonce),
        guard_counts(other_nonce),
    )
    boundary = broker_journal_boundary(account) if engine == "docker" else None
    command = result(
        *engine_command(account, engine), "start", "-a", container, timeout=45
    )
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
    if boundary is not None:
        wait_until(
            lambda: fresh_approval_refusal(boundary),
            f"No fresh missing-approval diagnostic from {boundary[0]} for the refused start",
        )
    print(
        "same-name unarmed launch refused for",
        account.pw_uid,
        "while UID",
        other[0].pw_uid,
        "was armed",
        flush=True,
    )


def launch(engine, instance, other):
    account, side, container, nonce = instance
    _, other_side, _, other_nonce = other
    before = counters(side), guard_counts(nonce)
    foreign = counters(other_side), guard_counts(other_nonce)
    boundary = broker_journal_boundary(account)
    try:
        reply = json.loads(engine_run(account, engine, "start", "-a", container))
    except RuntimeError:
        report_admission_refusal(boundary)
        raise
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


def unrelated(engine, instances):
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
    require_unused_name(account, engine, CONTROL)
    reply = json.loads(
        engine_run(
            account,
            engine,
            "run",
            "--rm",
            "--pull=never",
            f"--name={CONTROL}",
            f"--network={network(engine)}",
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
        "--owner",
        required=True,
        help="existing ordinary account (with the ADR image for Podman)",
    )
    parser.add_argument(
        "--wrapper", type=Path, required=True, help="built palladium-rootless binary"
    )
    parser.add_argument(
        "--guard", type=Path, required=True, help="built shared egress.o"
    )
    parser.add_argument("--engine", choices=("podman", "docker"), default="podman")
    parser.add_argument(
        "--docker-image", type=Path, help="local Docker archive with the ADR image"
    )
    parser.add_argument(
        "--dockerd-rootless",
        type=Path,
        help="path to the matching Moby rootless script",
    )
    args = parser.parse_args()
    engine = args.engine
    if engine == "docker" and (
        args.docker_image is None or args.dockerd_rootless is None
    ):
        parser.error("Docker requires --docker-image and --dockerd-rootless")
    if engine == "podman" and (
        args.docker_image is not None or args.dockerd_rootless is not None
    ):
        parser.error("Docker options require --engine docker")
    wrapper, guard = args.wrapper.resolve(), args.guard.resolve()
    check(
        wrapper.is_file() and guard.is_file(),
        "The adapter and guard object must already be built",
    )
    check(
        os.geteuid() == 0 and run("systemd-detect-virt", "--vm") == "qemu",
        "Use the prepared disposable guest",
    )
    if engine == "docker":
        daemon, archive = args.dockerd_rootless.resolve(), args.docker_image.resolve()
        check(
            daemon.is_file() and os.access(daemon, os.X_OK) and archive.is_file(),
            "The matching Docker rootless script and local image archive are required",
        )
    # Both owners need to be able to enter the inherited working directory.
    os.chdir("/")
    first = pwd.getpwnam(args.owner)
    check(
        first.pw_uid != 0 and Path(first.pw_dir).parent == Path("/home"),
        "Select an ordinary /home account",
    )
    if engine == "podman":
        check(
            owned_socket(runtime_socket(first), first.pw_uid),
            "The existing owner's Podman socket must be active",
        )
        versions = podman(
            first, "info", "--format={{.Host.CgroupsVersion}} {{.Host.CgroupManager}}"
        )
        check(
            versions == "v2 systemd",
            f"Unexpected runtime cgroup configuration: {versions}",
        )
    else:
        check_user_manager(first)
        data_root = docker_data_root(first)
        check(
            not (data_root.exists() or data_root.is_symlink()),
            f"Select a fresh Docker owner without an existing store: {data_root}",
        )
        for unit in ("docker.service", "docker.socket", DOCKER_UNIT):
            state = unit_account(first, "show", unit, "-p", "ActiveState", "--value")
            check(state in {"inactive", ""}, f"Fixture requires inactive {unit}")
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
        workloads = (
            sorted(
                podman(
                    first, "ps", "--all", "--format={{.ID}} {{.Names}} {{.State}}"
                ).splitlines()
            )
            if engine == "podman"
            else []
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
        print(
            "Existing Podman workloads and Docker service preserved"
            if engine == "podman"
            else "Existing Docker service state preserved",
            flush=True,
        )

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
        assert_isolated_mappings(first, second)
        if engine == "podman":
            unit_account(second, "start", "podman.socket")
            assert_isolated_owners(first, second, engine)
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

        if engine == "docker":
            check_user_manager(second)
            stores = [
                setup_docker(stack, account, daemon, archive, side)
                for side, account in enumerate((first, second))
            ]
            check(
                all(left != right for left, right in zip(*stores, strict=True)),
                "Docker engine IDs and data roots must be distinct",
            )
            assert_isolated_owners(first, second, engine)
            namespaces = [
                docker_receiver_routes(account) for account in (first, second)
            ]
            check(
                namespaces[0] != namespaces[1],
                "RootlessKit namespaces must be distinct",
            )
            print(
                "independent Docker stores and RootlessKit namespaces",
                stores,
                namespaces,
                flush=True,
            )
        left = create_assignment(stack, first, engine, 0)
        right = create_assignment(stack, second, engine, 1)
        unrelated(engine, (left, right))
        for instance, other in ((left, right), (right, left)):
            account, _, container, _ = instance
            administer("arm", account, container)
            reject_unarmed(engine, other, instance)
            launch(engine, instance, other)

    print(
        f"PASS two distinct rootless {engine} owners with opposite first-send dual-stack rules",
        flush=True,
    )


if __name__ == "__main__":
    main()
