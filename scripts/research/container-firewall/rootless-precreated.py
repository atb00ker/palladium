"""Exercise two guarded Podman siblings with supplied namespaces in an offline QEMU guest."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
import importlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import time

from measure import ADDRESSES, IMAGE, delta

owners = importlib.import_module("rootless-owners")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
guest = importlib.import_module("container-guard")

PROC = Path("/proc")
CGROUP = Path("/sys/fs/cgroup")
CAPS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
NS_GET_NSTYPE = 0xB703
CLONE_NEWNET = 0x40000000
KEEPER = """
import os, subprocess, sys
from pathlib import Path

path = Path(sys.argv[1])
subprocess.run(["unshare", f"--net={path}", "ip", "link", "set", "lo", "up"], check=True, timeout=15)
try:
    record = path.with_suffix(".tmp")
    record.write_text(str(os.getpid()))
    record.rename(path.with_suffix(".pid"))
    sys.stdin.buffer.read(1)
finally:
    subprocess.run(["umount", "--", str(path)], check=True, timeout=15)
"""
WITNESS = """#!/usr/bin/python3 -B
import json, os, subprocess, sys, time
from pathlib import Path

args = sys.argv[1:]
runtime = "/usr/bin/crun"
if "create" not in args:
    os.execv(runtime, [runtime, *args])
if len(args) != 7 or args[:3] != ["--systemd-cgroup", "create", "--bundle"] or args[4] != "--pid-file":
    sys.exit("Unexpected Podman conmon create arguments")
work = Path(__file__).parent / "owner"
if (work / "created").exists():
    sys.exit("Unexpected second OCI create")
subprocess.run([runtime, *args], check=True)
marker = work / "created.tmp"
marker.write_text(json.dumps([os.getpid(), args[3], args[5], args[6]]))
marker.rename(work / "created")
deadline = time.monotonic() + 30
while not (work / "release").exists() and time.monotonic() < deadline:
    time.sleep(0.025)
sys.exit(0 if (work / "release").exists() else 125)
"""
CLIENT = """
with open("/proc/self/status") as source:
    status = {line.partition(":")[0]: line.partition(":")[2].strip() for line in source}
if any(status.get(cap) != "0000000000000000" for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")) or status.get("NoNewPrivs") != "1":
    raise RuntimeError("The workload retained capabilities or could acquire privileges")
""" + owners.CLIENT


def identity(path):
    stat = path.stat()
    return stat.st_dev, stat.st_ino


def members(network):
    found = set()
    for process in PROC.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            for task in (process / "task").iterdir():
                try:
                    if identity(task / "ns/net") == network:
                        found.add((int(process.name), int(task.name)))
                except FileNotFoundError:
                    continue
        except FileNotFoundError:
            continue
    return found


def wait_record(process, path):
    def ready():
        owners.check(process.poll() is None, "A fixture process exited before reporting its witness")
        return path.is_file()
    owners.wait_until(ready, f"No fixture witness at {path.name}")
    return path.read_text()


def finish_keeper(process):
    process.stdin.close()
    owners.check(process.wait(timeout=30) == 0, "Owner-view namespace cleanup failed")


def namespace(stack, account, work):
    path = work / "netns"
    path.touch(mode=0o600, exist_ok=False)
    os.chown(path, account.pw_uid, account.pw_gid)
    keeper = subprocess.Popen(
        owners.user(account, "podman", "unshare", "python3", "-B", "-c", KEEPER, str(path)),
        stdin=subprocess.PIPE,
    )
    stack.callback(finish_keeper, keeper)
    pid = int(wait_record(keeper, path.with_suffix(".pid")))
    view = process_view(account, pid)
    mounted = view / str(path).lstrip("/")
    handle = stack.enter_context(mounted.open("rb"))
    pinned = os.fstat(handle.fileno())
    network = pinned.st_dev, pinned.st_ino
    owners.check(
        fcntl.ioctl(handle, NS_GET_NSTYPE) == CLONE_NEWNET
        and network == identity(mounted) and network != identity(PROC / "self/ns/net")
        and not members(network),
        "Expected an empty, dedicated network namespace",
    )
    return path, pid, mounted, network


def process_view(account, pid):
    process = PROC / str(pid)
    owners.check(type(pid) is int and pid > 1 and process.stat().st_uid == account.pw_uid,
                 "Unexpected process identity or owner")
    return process / "root"


def verify_program(group, nonce, child=None):
    pin, = [pin for pin in (owners.PIN_ROOT / nonce).iterdir() if re.fullmatch(r"[a-f0-9]{64}", pin.name)]
    program = json.loads(owners.run("bpftool", "-j", "prog", "show", "pinned", str(pin)))
    hook, = json.loads(owners.run("bpftool", "-j", "cgroup", "show", str(group)))
    owners.check(program["name"] == "pd_egress" and hook["id"] == program["id"]
                 and hook["attach_type"] == "cgroup_inet_egress" and hook["attach_flags"] == "multi",
                 "The slice lacks its exact pinned egress program")
    if child is not None:
        hooks = json.loads(owners.run("bpftool", "-j", "cgroup", "show", str(CGROUP / child.lstrip("/")), "effective"))
        owners.check([entry["id"] for entry in hooks if entry["attach_type"] == "cgroup_inet_egress"] == [program["id"]],
                     "The exact OCI init cgroup lacks the expected effective egress program")
    return identity(group), program["id"]


@dataclass(frozen=True)
class Workload:
    container: str
    nonce: str
    side: int
    group: Path
    work: Path
    path: Path
    keeper: int
    mounted: Path
    network: tuple
    fields: dict
    installed: tuple


def inspect(account, subject, expected, pid):
    row, = json.loads(owners.podman(account, "inspect", "--type", "container", subject.container))
    state = row["State"]
    # Podman inspect calls a configured workload created, and an OCI-created workload initialized.
    owners.check(
        row["Id"] == subject.container and row["HostConfig"]["NetworkMode"] == f"ns:{subject.path}"
        and state["Status"] == expected and state["Pid"] == pid and state["Running"] is False,
        f"Podman did not confirm the exact {expected} workload",
    )


def create_init(account, subject):
    command = owners.user(account, "podman", "init", subject.container)
    with subprocess.Popen(("/usr/bin/timeout", "45", *command)) as creating:
        witness, bundle, pidfile, container = json.loads(wait_record(creating, subject.work / "created"))
        view = process_view(account, witness)
        bundle = Path(bundle)
        expected = Path(account.pw_dir) / ".local/share/containers/storage/overlay-containers"
        expected_pidfile = Path(f"/run/user/{account.pw_uid}/containers/overlay-containers") / subject.container / "userdata/pidfile"
        owners.check(container == subject.container and bundle == expected / container / "userdata"
                     and Path(pidfile) == expected_pidfile, "Unexpected OCI create paths")
        config = json.loads((view / str(bundle / "config.json").lstrip("/")).read_text())
        network = [entry for entry in config["linux"]["namespaces"] if entry["type"] == "network"]
        owners.check(network == [{"type": "network", "path": str(subject.path)}]
                     and identity(view / str(subject.path).lstrip("/")) == subject.network,
                     "The OCI runtime view changed the supplied namespace")
        init = int((view / pidfile.lstrip("/")).read_text())
        for _ in range(2):
            owners.check(creating.poll() is None and members(subject.network) == {(init, init)},
                         "OCI create left an unexpected task in the supplied namespace")
            time.sleep(0.075)
        (subject.work / "release").touch(exist_ok=False)
        owners.check(creating.wait(timeout=45) == 0, "Podman init failed after observation")
    inspect(account, subject, "initialized", init)
    return init


def check_init(account, subject, init):
    process_view(account, init)
    process = PROC / str(init)
    child = f"/{subject.group.relative_to(CGROUP)}/libpod-{subject.container}.scope/container"
    status = dict(line.split(":\t", 1) for line in (process / "status").read_text().splitlines() if ":\t" in line)
    owners.check((process / "cgroup").read_text() == f"0::{child}\n"
                 and identity(process / "ns/net") == subject.network
                 and identity(subject.mounted) == subject.network
                 and all(status.get(cap) == "0000000000000000" for cap in CAPS)
                 and status.get("NoNewPrivs") == "1"
                 and status.get("NSpid", "").split()[-1:] == ["1"]
                 and not any(os.readlink(fd).startswith("socket:") for fd in (process / "fd").iterdir()),
                 "The stopped OCI init has unexpected placement, privileges or sockets")
    owners.check(verify_program(subject.group, subject.nonce, child) == subject.installed,
                 "The exact egress attachment changed before start")


def stop_pasta(helper):
    if helper.poll() is None:
        helper.terminate()
        try:
            helper.wait(timeout=10)
        except subprocess.TimeoutExpired:
            helper.kill()
            helper.wait(timeout=5)


def receiver_routes(mounted):
    routes = []
    for address in ADDRESSES:
        family = "-6" if ":" in address else "-4"
        result = subprocess.run(
            ("nsenter", f"--net={mounted}", "--", "ip", family, "-j", "route", "get", address),
            check=False, capture_output=True, text=True, timeout=5,
            env=os.environ | {"LC_ALL": "C"},
        )
        if result.returncode:
            owners.check("Network is unreachable" in result.stderr, "Unable to inspect the supplied namespace routes")
            routes.append(None)
        else:
            entry, = json.loads(result.stdout)
            routes.append(entry["dev"])
    return set(routes)


def has_tap(process, tap):
    for descriptor in (process / "fdinfo").iterdir():
        try:
            fields = descriptor.read_text().splitlines()
            if any(line.startswith("iff:") and line.split(":", 1)[1].strip() == tap for line in fields):
                return True
        except FileNotFoundError:
            continue
    return False


def pasta(stack, account, subject, init, *, pinned_init=False):
    owners.check(receiver_routes(subject.mounted) == {None},
                 "A receiver route existed before starting pasta")
    if pinned_init:
        # Debian's pasta profile explicitly supports a procfs network namespace.
        # Only the probe's already guarded, stopped init can supply this PID.
        tap = "pdt" + subject.nonce[:12]
        pidfd = os.pidfd_open(init)
        stack.callback(os.close, pidfd)
        target = PROC / str(init) / "ns/net"
        mapped = process_view(account, subject.keeper) / target.relative_to("/")

        def verify_target():
            check_init(account, subject, init)
            owners.check(identity(target) == identity(mapped) == subject.network
                         and not select.select([pidfd], [], [], 0)[0],
                         "The pinned stopped init or mapped namespace changed")

        verify_target()
    else:
        tap = "pdt" + subject.work.parent.name[-8:]
        target = subject.path
    helper = subprocess.Popen((
        "nsenter", "--target", str(subject.keeper), "--user", "--mount", "--setuid", "0", "--setgid", "0", "--no-fork", "--",
        "env", "-i", f"HOME={account.pw_dir}", "PATH=/usr/bin:/usr/sbin",
        "/usr/bin/pasta", "-f", "--netns-only", "--netns", str(target),
        "--config-net", "-i", owners.LINK, "-I", tap,
        "--outbound-if4", owners.LINK, "--outbound-if6", owners.LINK,
        "--no-map-gw", "--no-splice", "-t", "none", "-u", "none", "-T", "none", "-U", "none",
    ), stdin=subprocess.DEVNULL)
    stack.callback(stop_pasta, helper)

    def ready():
        owners.check(helper.poll() is None, "Foreground pasta exited before networking became ready")
        return receiver_routes(subject.mounted) == {tap}

    owners.wait_until(ready, "All isolated receiver routes must use the exact pasta TAP")
    if pinned_init:
        verify_target()
    process_view(account, helper.pid)
    helper_process = PROC / str(helper.pid)
    programs = [Path("/usr/bin/pasta"), Path("/usr/bin/pasta.avx2")]
    owners.check(identity(helper_process / "exe") in {identity(program) for program in programs if program.exists()}
                 and identity(helper_process / "ns/user") == identity(PROC / str(subject.keeper) / "ns/user")
                 and has_tap(helper_process, tap)
                 and all(group in (init, helper.pid) for group, _ in members(subject.network)),
                 "The watched helper did not own the expected TAP or namespace")
    return helper


def prepare(stack, account, side):
    nonce = secrets.token_hex(16)
    unit = f"palladium{nonce}.slice"
    owners.unit_account(account, "start", unit)

    def stop_slice():
        if not (owners.PIN_ROOT / nonce).exists():
            owners.unit_account(account, "stop", unit)

    stack.callback(stop_slice)
    uid = account.pw_uid
    group = CGROUP / f"user.slice/user-{uid}.slice/user@{uid}.service" / unit
    owners.check(owners.unit_account(account, "show", unit, "-p", "ControlGroup", "--value") == f"/{group.relative_to(CGROUP)}",
                 "The user's systemd manager returned a different cgroup")
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pd137-precreated-", dir=f"/run/user/{uid}")))
    work.chmod(0o755)
    owner_work = work / "owner"
    owner_work.mkdir(mode=0o700)
    os.chown(owner_work, uid, account.pw_gid)
    path, keeper, mounted, network = namespace(stack, account, owner_work)
    wrapper = work / "oci-witness"
    wrapper.write_text(WITNESS)
    wrapper.chmod(0o755)
    container = owners.podman(
        account, "create", "--pull=never", f"--name={work.name}", f"--runtime={wrapper}",
        f"--network=ns:{path}", f"--cgroup-parent={unit}", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--ipc=private", "--restart=no",
        "--cgroups=no-conmon", IMAGE, "python", "-c", CLIENT, str(side),
    )
    owners.check(re.fullmatch(r"[a-f0-9]{64}", container) is not None, "Podman did not return an exact ID")
    fields = {"ENGINE": "podman", "OWNER": uid, "SIDE": side, "CONTAINER": container, "NONCE": nonce}
    installed = False

    def cleanup():
        owners.podman(account, "rm", "-f", container)
        if installed:
            owners.run(*guest.driver(fields, "retire"))

    stack.callback(cleanup)
    owners.run(*guest.driver(fields, "install"))
    installed = True
    return Workload(container, nonce, side, group, owner_work, path, keeper, mounted,
                    network, fields, verify_program(group, nonce))


def launch(account, subject, sibling, helpers, previous=None):
    side = subject.side
    before = owners.counters(side), guest.hook_stats(subject.nonce)
    foreign = owners.counters(sibling.side), guest.hook_stats(sibling.nonce)
    with guest.admission(subject.fields) as gate:
        inspect(account, subject, "created", 0)
        init = create_init(account, subject)
        helper = pasta(helpers, account, subject, init)
        owners.check(
            gate.poll() is None and before[1] == [0] * 8
            and before == (owners.counters(side), guest.hook_stats(subject.nonce)),
            "Unexpected egress before first start",
        )
        if previous is not None:
            routes = receiver_routes(subject.mounted)
            other_routes = receiver_routes(sibling.mounted)
            owners.check(previous.poll() is None and None not in routes and None not in other_routes
                         and routes.isdisjoint(other_routes),
                         "Both siblings must have live and distinct TAP routes before helper loss")
            stop_pasta(previous)
            owners.wait_until(lambda: receiver_routes(sibling.mounted) == {None},
                              "The retired helper's TAP routes must disappear")
            owners.check(helper.poll() is None and receiver_routes(subject.mounted) == routes
                         and (owners.counters(side), guest.hook_stats(subject.nonce)) == before
                         and (owners.counters(sibling.side), guest.hook_stats(sibling.nonce)) == foreign
                         and verify_program(sibling.group, sibling.nonce) == sibling.installed,
                         "Helper loss changed sibling transport, guard or counters before start")
        check_init(account, subject, init)
        owners.check(gate.poll() is None and helper.poll() is None,
                     "The guard driver or surviving helper exited before start")
        reply = json.loads(owners.podman(account, "start", "-a", subject.container))
        owners.check(gate.poll() is None and helper.poll() is None, "The guard driver or pasta exited during first send")
    owners.run(*guest.driver(subject.fields, "verify"))
    owners.check(verify_program(subject.group, subject.nonce) == subject.installed,
                 "The exact guard changed during first send")
    owners.check((owners.counters(sibling.side), guest.hook_stats(sibling.nonce)) == foreign,
                 "Sibling traffic or decisions changed during this launch")
    counted = delta(guest.hook_stats(subject.nonce), before[1])
    arrived = delta(owners.counters(side), before[0])
    owners.check(min(counted) > 0, "Missing a TCP or UDP permit or refusal for one address family")
    guest.verify_arrivals(side, reply, arrived)
    if previous is not None:
        print("PASS one helper exited without changing the other sibling's routes or either guard",
              flush=True)
    print(f"PASS sibling {side} guard {subject.installed[1]} first send", counted, arrived, flush=True)
    return helper


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--owner", required=True)
    args = parser.parse_args()
    owners.check(os.geteuid() == 0 and owners.run("systemd-detect-virt", "--vm") == "qemu",
                 "Use an offline disposable QEMU guest as root")
    owners.check(not any((link / "device").exists() for link in Path("/sys/class/net").iterdir())
                 and all(not json.loads(owners.run("ip", family, "-j", "route", "show", "default")) for family in ("-4", "-6")),
                 "The guest must have no physical or emulated interface and no default route")
    owners.check(Path("/run/pd131").is_dir() and owners.PIN_ROOT.is_dir() and not any(owners.PIN_ROOT.iterdir()),
                 "Prepare an empty guard pin directory and the guest driver marker")
    for path in (guest.DRIVER, owners.GUARD):
        metadata = Path(path).lstat()
        owners.check(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and not metadata.st_mode & 0o022,
                     f"Expected a root-controlled regular file at {path}")
    account = pwd.getpwnam(args.owner)
    owners.check(account.pw_uid != 0 and Path(account.pw_dir).parent == Path("/home"), "Select an ordinary /home owner")
    os.chdir("/")
    owners.check_user_manager(account)
    owners.check(owners.podman(account, "image", "inspect", "--format={{.Id}}", IMAGE) == IMAGE, "Load the pinned image without networking")
    print("LAB ONLY: the crun witness bypasses production admission and the independent driver verifies the stock guard.", flush=True)
    print(owners.run("sha256sum", guest.DRIVER, owners.GUARD), flush=True)
    with ExitStack() as stack:
        owners.setup_receiver(stack)
        left, right = [prepare(stack, account, side) for side in range(2)]
        owners.check(left.network != right.network and left.installed[1] != right.installed[1],
                     "The siblings must have separate namespace and guard identities")
        before = [guest.hook_stats(subject.nonce) for subject in (left, right)]
        receiver = owners.counters(0)
        reply = json.loads(owners.user_run(account, "python3", "-c", owners.CLIENT, "0"))
        owners.check(reply == dict.fromkeys(ADDRESSES, ["reply", "reply"])
                     and min(delta(owners.counters(0), receiver)) > 0
                     and [guest.hook_stats(subject.nonce) for subject in (left, right)] == before,
                     "Ordinary host traffic did not stay outside both guards")
        print("PASS ordinary owner host traffic stayed outside both guards", flush=True)
        with ExitStack() as helpers:
            previous = launch(account, left, right, helpers)
            launch(account, right, left, helpers, previous)
    print("PASS opposite first-send IPv4 and IPv6 TCP/UDP rules for two supplied namespaces under one owner", flush=True)


if __name__ == "__main__":
    main()
