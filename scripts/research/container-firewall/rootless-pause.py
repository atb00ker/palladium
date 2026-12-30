"""Bind a real stopped Podman container to the QEMU namespace reservation probe."""

import argparse
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import select
import signal
import stat
import subprocess
import time


helpers = runpy.run_path(str(Path(__file__).with_name("rootless-owners.py")))
check, run, user = (helpers[name] for name in ("check", "run", "user"))
IMAGE = helpers["IMAGE"]
ROOT = Path("/run/palladium-rootless")
INVENTORY_FILE = Path("/etc/palladium/firewall-inventory.json")
OPT_IN = ROOT / "netns-diagnostic.json"
INVENTORY = "/usr/bin/palladium-inventory"
PROBE = "/usr/lib/palladium/netns-diagnostic-probe"
PRESENTER = "/usr/lib/palladium/netns-diagnostic-presenter"
INSTANCE = "pause-proof"
TEST = "linux::netns_probe::present::stopped::bind_stopped_podman_namespace"


def command(*args):
    return run(*args, timeout=25)


def protected(path, is_directory):
    info = path.lstat()
    is_type = stat.S_ISDIR if is_directory else stat.S_ISREG
    check(is_type(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
          f"Expected a protected root-owned path: {path}")
    return info


def offline_guest():
    check(os.getuid() == os.geteuid() == 0 and command("systemd-detect-virt", "--vm") == "qemu",
          "Use root in a disposable offline QEMU guest")
    links = json.loads(command("/usr/sbin/ip", "-json", "link", "show", "up"))
    check(all(link["ifname"] == "lo" for link in links), "Disconnect all active non-loopback guest links")


def fresh_guest(owner, other):
    check(owner.pw_uid != other.pw_uid and all(
        account.pw_uid not in (0, 65534) and Path(account.pw_dir).parent == Path("/home")
        for account in (owner, other)
    ), "Use two distinct ordinary guest accounts")
    for path in (INVENTORY_FILE, OPT_IN):
        check(not os.path.lexists(path), f"Use a fresh guest with this path absent: {path}")
    for path in (ROOT, ROOT / "netns", INVENTORY_FILE.parent, Path(PROBE).parent):
        protected(path, True)
    for path in (PROBE, PRESENTER, INVENTORY):
        check(protected(Path(path), False).st_mode & 0o100, f"Expected an executable: {path}")


def preflight(owner, other):
    fresh_guest(owner, other)
    socket = helpers["runtime_socket"](owner)
    check(helpers["owned_socket"](socket, owner.pw_uid), f"Prepare the owner's Podman socket: {socket}")


def identity(info):
    return [info.st_dev, info.st_ino]


def private_json(stack, path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as output:
        created = identity(os.fstat(output.fileno()))

        def cleanup():
            check(identity(path.lstat()) == created, f"Fixture file was replaced: {path}")
            path.unlink()

        stack.callback(cleanup)
        json.dump(value, output)


def child(stack, *args, stderr=None):
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)

    def cleanup():
        if not process.stdin.closed:
            process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        finally:
            process.stdout.close()

    stack.callback(cleanup)
    return process


def announcement(process, marker):
    deadline = time.monotonic() + 30
    pending = b""
    total = 0
    while total < 65536:
        readable, _, _ = select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))
        if not readable or time.monotonic() >= deadline:
            break
        data = os.read(process.stdout.fileno(), min(4096, 65536 - total))
        if not data:
            break
        total += len(data)
        pending += data
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            if not marker:
                return line
            if marker in line:
                return line.split(marker, 1)[1]
            print(line.decode(errors="replace"), flush=True)
    raise RuntimeError("The guest child did not report readiness within its output and time limits")


def fresh_view(podman, path):
    rows = podman("unshare", "/usr/bin/stat", "-L", "--format=%d:%i", "--",
                  "/proc/self/ns/user", "/proc/self/ns/mnt", str(path)).splitlines()
    user_ns, mount_ns, net = ([int(part) for part in row.split(":")] for row in rows)
    return user_ns, mount_ns, net


def same_views(owner, other, path, evidence):
    check(fresh_view(owner, path) == (evidence["user"], evidence["mount"], evidence["network"]),
          "A fresh owner invocation did not see the exact pause view and retained namespace")
    user_ns, mount_ns, target = fresh_view(other, path)
    check(user_ns != evidence["user"] and mount_ns != evidence["mount"] and target == evidence["placeholder"],
          "The unrelated owner's pause view changed")
    host = protected(path, False)
    check(host.st_mode & 0o7777 == 0o444 and host.st_nlink == 1 and host.st_size == 0
          and identity(host) == evidence["placeholder"], "The protected host placeholder changed")


def verify_stopped(podman, container, path):
    row, = json.loads(podman("inspect", "--type", "container", container))
    state = row["State"]
    check(row["Id"] == container and row["Image"].removeprefix("sha256:") == IMAGE
          and row["HostConfig"]["NetworkMode"] == f"ns:{path}"
          and state["Status"] == "created" and type(state["Pid"]) is int and state["Pid"] == 0
          and state["Running"] is False, "Podman did not report the exact stopped subject and namespace")


def observed_target(name, uid):
    for _ in range(3):
        report = json.loads(command(INVENTORY))
        if report["endpoints"].get(INSTANCE) == "online":
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("The staged Podman socket is offline")
    row, = [item for item in report["workloads"]
            if item["instance"] == INSTANCE and item["display_name"] == name]
    check(row["runtime"] == "podman" and row["owner_uid"] == uid and row["reason"] == "container_stopped"
          and row["incarnation"] is None and row["target"]["kind"] == "container",
          "Inventory did not report the stopped Podman target")
    return row["target"]["id"]


def keeper(stack, owner):
    keeper = child(stack, *user(owner, "/usr/bin/podman", "unshare", "/usr/bin/sh", "-c",
                                'printf "%s\\n" "$$"; exec /usr/bin/cat'))
    return int(announcement(keeper, b""))


def reserve(stack, witness_stack, owner, pid, test):
    private_json(stack, OPT_IN, {"uid": owner.pw_uid, "gid": owner.pw_gid, "keeper": pid})
    witness = child(witness_stack, PROBE, "--ignored", "--nocapture", "--exact", test)
    evidence = json.loads(announcement(witness, b"PALLADIUM_RESERVED "))
    path = Path(evidence["path"])
    check(path.name == "net" and path.parent.parent == ROOT / "netns" / str(owner.pw_uid)
          and re.fullmatch(r"[a-f0-9]{32}", path.parent.name), "Unexpected reserved namespace path")
    return witness, evidence, path


def inventory(stack, owner, container, path=INVENTORY_FILE):
    private_json(stack, path, {"version": 1, "instances": [{
        "id": INSTANCE, "runtime": "podman", "owner_uid": owner.pw_uid,
        "socket": str(helpers["runtime_socket"](owner)),
        "bindings": [{"deployment": "reservation-proof", "container_id": container}],
    }]})


def probe(owner, other):
    def podman(*args):
        return command(*user(owner, "/usr/bin/podman", *args))

    def unrelated(*args):
        return command(*user(other, "/usr/bin/podman", *args))

    check(podman("--version") == "podman version 5.4.2", "Expected Debian Podman 5.4.2")
    check(podman("image", "inspect", "--format={{.Id}}", IMAGE) == IMAGE, "Load the pinned image before going offline")
    list_ids = ("ps", "--all", "--quiet", "--no-trunc")
    baseline = sorted(unrelated(*list_ids).splitlines())
    with ExitStack() as stack, ExitStack() as witness_stack:
        pid = keeper(stack, owner)
        witness, evidence, path = reserve(stack, witness_stack, owner, pid, TEST)
        same_views(podman, unrelated, path, evidence)

        name = f"pd137-pause-{path.parent.name}"
        container = podman("create", "--pull=never", f"--name={name}", f"--network=ns:{path}",
                           "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ipc=private",
                           "--restart=no", "--cgroups=no-conmon", IMAGE, "/bin/true")
        check(re.fullmatch(r"[a-f0-9]{64}", container), "Podman did not return a full container ID")
        stack.callback(podman, "rm", container)
        verify_stopped(podman, container, path)
        inventory(stack, owner, container)
        reply = json.dumps({"home": owner.pw_dir, "instance": INSTANCE,
                            "target": observed_target(name, owner.pw_uid), "container": container}).encode()
        output, _ = witness.communicate(input=reply, timeout=40)
        print(output.decode(errors="replace"), end="", flush=True)
        check(witness.returncode == 0, "The Rust probe did not verify and bind the actual stopped subject")
        same_views(podman, unrelated, path, evidence)
        verify_stopped(podman, container, path)
        check(sorted(unrelated(*list_ids).splitlines()) == baseline, "The unrelated owner's container inventory changed")
    print(f"PASS stock pause view, real stopped binding and unchanged host and other owner, master group {evidence['master_group']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--other-owner", required=True)
    options = parser.parse_args()
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    offline_guest()
    owner, other = (pwd.getpwnam(name) for name in (options.owner, options.other_owner))
    preflight(owner, other)
    probe(owner, other)


if __name__ == "__main__":
    main()
