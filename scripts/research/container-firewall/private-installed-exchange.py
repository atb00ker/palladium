"""Native client for the disposable installed private exchange worker."""

import argparse
import array
import fcntl
import hashlib
import json
import os
import select
import socket
import stat
import struct
import subprocess
import time
from pathlib import Path

DOMAIN = Path("/run/palladium-watch-pause")
SOCKET = Path("/run/palladium-inventory.sock")
WORKER = Path("/usr/lib/palladium/palladium-inventory-pause-exchange")
TEMPLATE = Path("/usr/lib/systemd/system/palladium-inventory@.service")
CONFIG = Path("/etc/palladium/firewall-inventory.json")
BOOT = Path("/proc/sys/kernel/random/boot_id")
DROP_IN = "/run/systemd/system/palladium-inventory@.service.d/pause-exchange.conf"
CREDS = struct.Struct("3i")
FRAME_LIMIT = 1024 * 1024


def need(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def command(*args):
    return subprocess.check_output(args, text=True, timeout=5).strip()


def identity(path):
    entry = path.stat()
    return [entry.st_dev, entry.st_ino]


def remaining(deadline):
    wait = deadline - time.monotonic()
    need(wait > 0, "Private exchange exceeded the deadline")
    return wait


def receive(connector, deadline, allow_close=False):
    frame = bytearray()
    sender = None
    while len(frame) < FRAME_LIMIT:
        connector.settimeout(remaining(deadline))
        data, ancillary, flags, _ = connector.recvmsg(
            min(4096, FRAME_LIMIT - len(frame)), socket.CMSG_SPACE(CREDS.size), socket.MSG_CMSG_CLOEXEC
        )
        for level, kind, raw in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                descriptors = array.array("i")
                descriptors.frombytes(raw[:len(raw) - len(raw) % descriptors.itemsize])
                for fd in descriptors:
                    os.close(fd)
        need(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), "Truncated worker credentials")
        if not data:
            # A zero-byte read can still carry credentials. EOF is only a close indication.
            credential_only = len(ancillary) <= 1 and all(
                level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(raw) == CREDS.size
                for level, kind, raw in ancillary
            )
            need(allow_close and not frame and credential_only, "Worker closed an incomplete private frame")
            return None, None
        need(len(ancillary) == 1, "Expected one kernel credential per worker chunk")
        level, kind, data_cred = ancillary[0]
        need(level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS, "Unexpected ancillary data")
        current = CREDS.unpack(data_cred)
        need(current[0] > 1 and current[1] == 0 and (sender is None or sender == current), "Worker sender changed")
        sender = current
        frame.extend(data)
        if b"\n" in frame:
            need(frame.endswith(b"\n") and frame.count(b"\n") == 1, "Unexpected extra worker frame")
            return sender, json.loads(frame)
    raise RuntimeError("Oversized private frame")


def inspect_worker(sender):
    workers = command("systemctl", "list-units", "--type=service", "--state=running", "--plain", "--no-legend",
                      "--no-pager", "palladium-inventory@*.service").splitlines()
    need(len(workers) == 1, "Expected one running inventory worker")
    unit = workers[0].split()[0]
    fields = dict(line.split("=", 1) for line in command(
        "systemctl", "show", "--all", "--property=Id,MainPID,ActiveState,SubState,FragmentPath,DropInPaths", unit
    ).splitlines())
    pid = sender[0]
    need(fields["Id"] == unit and unit.startswith("palladium-inventory@") and unit.endswith(".service")
         and fields["ActiveState"] == "active" and fields["SubState"] == "running"
         and int(fields["MainPID"]) == pid and Path(fields["FragmentPath"]).samefile(TEMPLATE)
         and fields["DropInPaths"] == DROP_IN, "Kernel credentials did not identify the exact accepted systemd worker")
    proc = Path(f"/proc/{pid}")
    need((proc / "exe").samefile(WORKER) and stat.S_ISSOCK((proc / "fd/0").stat().st_mode)
         and (proc / "fd/0").samefile(proc / "fd/1"), "Worker executable or accepted socket changed")
    return identity(proc / "fd/0")


def ready(connector, deadline):
    connector.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    connector.settimeout(remaining(deadline))
    connector.connect(str(SOCKET))
    pid, uid, _ = CREDS.unpack(connector.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CREDS.size))
    need((pid, uid) == (1, 0), "Connector did not bind to the root systemd listener")
    sender, message = receive(connector, deadline)
    endpoint = inspect_worker(sender)
    need(message["kind"] == "ready" and message["frame"]["version"] == 1
         and message["frame"]["kind"] == "snapshot" and message["frame"]["sequence"] == 1,
         "Expected credential-bound private baseline snapshot")
    return sender, endpoint, message


def selected_sources(config, owner):
    result = []
    for entry in config["instances"]:
        need(entry["owner_uid"] == owner and entry["runtime"] == "podman", "Unexpected fixture instance")
        targets = []
        for binding in entry["bindings"]:
            need(not binding.get("compose"), "Use ordinary explicit fixture bindings")
            subject = ["palladium.inventory.v1", "podman", entry["id"], owner, entry["socket"],
                       ["bound", binding["deployment"], None]]
            targets.append(hashlib.sha256(json.dumps(subject, separators=(",", ":")).encode()).hexdigest())
        need(targets, "Expected bound targets in each fixture instance")
        result.append({"instance": entry["id"], "targets": sorted(targets)})
    need(result, "Expected one or more selected fixture instances")
    return sorted(result, key=lambda item: item["instance"])


def check_offline(report, sources, owner):
    expected = {(source["instance"], target) for source in sources for target in source["targets"]}
    rows = report["workloads"]
    need(report["endpoints"] == {source["instance"]: "offline" for source in sources}
         and len(rows) == len(expected)
         and {(row["instance"], row["target"]["id"]) for row in rows} == expected
         and all(row["owner_uid"] == owner and row["runtime"] == "podman" and row["target"]["kind"] == "container"
                 and row["coverage"] == "offline" and row["reason"] == "runtime_offline"
                 and row["incarnation"] is None for row in rows), "Ready snapshot did not match the exact offline set")


def protected_bytes(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        entry = os.fstat(stream.fileno())
        need(stat.S_ISREG(entry.st_mode) and entry.st_uid == 0 and entry.st_nlink == 1
             and stat.S_IMODE(entry.st_mode) == 0o600, "Expected a protected fixture input")
        contents = stream.read(limit + 1)
        need(len(contents) <= limit, "Oversized fixture input")
        return [entry.st_dev, entry.st_ino], contents


def lease_evidence(owner, lock):
    directory = DOMAIN.lstat()
    lock_entry = os.fstat(lock.fileno())
    lock_path = (DOMAIN / f"{owner}.lock").lstat()
    lock_inode = [lock_entry.st_dev, lock_entry.st_ino]
    need(stat.S_ISDIR(directory.st_mode) and directory.st_uid == 0 and stat.S_IMODE(directory.st_mode) == 0o700
         and stat.S_ISREG(lock_entry.st_mode) and lock_entry.st_uid == 0 and lock_entry.st_nlink == 1
         and stat.S_IMODE(lock_entry.st_mode) == 0o600 and lock_inode == [lock_path.st_dev, lock_path.st_ino],
         "Expected the protected lease directory and stable locked inode")
    marker, contents = protected_bytes(DOMAIN / f"{owner}.generation", 21)
    generation = int(contents)
    need(contents == f"{generation}\n".encode(), "Expected a canonical generation marker")
    return {"directory": [directory.st_dev, directory.st_ino], "lock": lock_inode,
            "marker": marker, "generation": generation}


def wait_exit(worker, deadline):
    poll = select.poll()
    poll.register(worker, select.POLLIN)
    events = poll.poll(int(remaining(deadline) * 1000))
    need(len(events) == 1 and events[0][0] == worker and events[0][1] & select.POLLIN, "Worker did not exit")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--owner-uid", type=int, required=True)
    args = parser.parse_args()
    need(os.getuid() == os.geteuid() == 0 and command("systemd-detect-virt", "--vm") == "qemu"
         and os.listdir("/sys/class/net") == ["lo"], "Requires a root shell in a no-NIC QEMU guest")
    owner = args.owner_uid
    need(owner > 0, "Use a nonzero owner UID")
    boot = BOOT.read_text().strip()
    config = protected_bytes(CONFIG, 256 * 1024)
    sources = selected_sources(json.loads(config[1]), owner)
    lock_path = DOMAIN / f"{owner}.lock"
    with os.fdopen(os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as lock:
        evidence = lease_evidence(owner, lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        listener = identity(SOCKET)
        workers, endpoints, watchers = set(), set(), set()
        original_request, original_frame = None, None

        def unchanged():
            need(lease_evidence(owner, lock) == evidence and protected_bytes(CONFIG, 256 * 1024) == config
                 and BOOT.read_text().strip() == boot and identity(SOCKET) == listener,
                 "Lease, config, boot or listener changed during the trial")

        for replay in (False, True, False):
            unchanged()
            deadline = time.monotonic() + 22
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connector:
                sender, endpoint, baseline = ready(connector, deadline)
                check_offline(baseline["frame"]["report"], sources, owner)
                watcher = baseline["watcher"]
                need(baseline["boot"] == boot and sender[0] not in workers
                     and tuple(endpoint) not in endpoints and watcher not in watchers,
                     "Reconnect changed the boot or reused the prior peer, endpoint or watcher")
                if original_frame is None:
                    original_frame = baseline["frame"]
                need(baseline["frame"] == original_frame, "Reconnect changed the offline baseline")
                workers.add(sender[0])
                endpoints.add(tuple(endpoint))
                watchers.add(watcher)
                unchanged()
                worker = os.pidfd_open(sender[0])
                try:
                    request = original_request if replay else {
                        "version": 1, "boot": boot, "watcher": watcher, "owner": owner, "sources": sources,
                        "held": evidence, "flushed": 1, "nonce": list(os.urandom(16)),
                    }
                    if original_request is None:
                        original_request = request
                    connector.settimeout(remaining(deadline))
                    connector.sendall(json.dumps(request).encode() + b"\n")
                    if replay:
                        need(receive(connector, deadline, allow_close=True) == (None, None),
                             "Old challenge was accepted on reconnect")
                    else:
                        returned, response = receive(connector, deadline)
                        need(returned == sender and response["kind"] == "evidence" and response["echo"] == request
                             and response["frame"] == {**original_frame, "sequence": 2}, "Private evidence did not match")
                        need(receive(connector, deadline, allow_close=True) == (None, None),
                             "Extra evidence after the one-shot reply")
                    wait_exit(worker, deadline)
                finally:
                    os.close(worker)
            unchanged()
            if replay:
                print("PASS installed reconnect rejected the prior connection's challenge", flush=True)
            else:
                print(f"PASS installed root worker {sender[0]} returned matching one-shot evidence", flush=True)
        print("PASS fresh positive after replay rejection with unchanged lease, config and boot", flush=True)


if __name__ == "__main__":
    main()
