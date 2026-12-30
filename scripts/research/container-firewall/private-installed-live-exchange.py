"""Verify one installed live-to-offline inventory worker in a disposable guest."""

import argparse
import fcntl
import importlib
import json
import os
import pwd
import re
import secrets
import select
import socket
import stat
import time
from pathlib import Path

wire = importlib.import_module("private-installed-exchange")
watcher = importlib.import_module("installed-watcher-two-owners")
owners = importlib.import_module("rootless-owners")
need = wire.need

VERSION = "5.4.2"
DIGEST = re.compile(r"[0-9a-f]{64}")
MARKER = wire.DOMAIN / "exchange-live"
FIREWALL_SOCKET = Path("/run/palladium/firewall.sock")


def require_guest():
    need(os.getuid() == os.geteuid() == 0
         and wire.command("/usr/bin/systemd-detect-virt", "--vm") == "qemu"
         and os.listdir("/sys/class/net") == ["lo"], "Use a root shell in a no-NIC QEMU guest")
    state = wire.command(
        "systemctl", "show", "palladium-firewalld.service", "--property=LoadState,ActiveState"
    )
    need(not os.path.lexists(FIREWALL_SOCKET) and set(state.splitlines()) == {"LoadState=loaded", "ActiveState=inactive"},
         "Keep the installed firewall daemon inactive")
    binary = wire.WORKER.lstat()
    need(stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and stat.S_IMODE(binary.st_mode) == 0o755,
         "Expected the root-owned staged worker executable")


def selected_config(config, account, container):
    need(len(config["instances"]) == 1, "Expected one configured source")
    source, = config["instances"]
    need(len(source["bindings"]) == 1, "Expected one configured binding")
    binding, = source["bindings"]
    need(config["version"] == 1 and source["socket"] == str(owners.runtime_socket(account))
         and binding["container_id"] == container and binding.get("compose") is None,
         "Fixture config must match the independent full ID and literal stock socket")
    return wire.selected_sources(config, account.pw_uid)


def check_subject(account, container):
    def podman(*args):
        return owners.user_run(account, "/usr/bin/podman", "--remote", "--url",
                               f"unix://{owners.runtime_socket(account)}", *args, timeout=12)

    need(podman("version", "--format", "{{.Client.Version}} {{.Server.Version}}") == f"{VERSION} {VERSION}"
         and podman("info", "--format", "{{.Host.Security.Rootless}}") == "true",
         "Expected stock Podman 5.4.2 and a rootless server")
    need(podman("ps", "--all", "--quiet", "--no-trunc").splitlines() == [container],
         "Use a dedicated owner store with only the fixture container")
    row, = json.loads(podman("container", "inspect", container))
    state = row["State"]
    need(row["Id"] == container and row["Name"].lstrip("/") == watcher.NAME and row["Pod"] == ""
         and row["Image"].removeprefix("sha256:") == owners.IMAGE and row["HostConfig"]["NetworkMode"] == "none"
         and state["Status"] == "running" and state["Running"] is True and state["Pid"] > 1,
         "Expected the exact running non-pod fixture from the pinned image with network=none")


def report(frame, sequence):
    need((frame["version"], frame["kind"], frame["sequence"]) == (1, "snapshot", sequence)
         and DIGEST.fullmatch(frame["report"]["revision"]), "Expected a sequenced v1 inventory snapshot")
    return frame["report"]


def check_live(snapshot, sources, account):
    source, = sources
    target, = source["targets"]
    row, = snapshot["workloads"]
    need(snapshot["endpoints"] == {source["instance"]: "online"} and row["instance"] == source["instance"]
         and row["target"] == {"kind": "container", "id": target} and watcher.live(row, account, watcher.NAME)
         and DIGEST.fullmatch(row["incarnation"]), "Live snapshot did not match the exact bound incarnation")


def acquire(lock):
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def exchange(connector, lock, account, sources, boot, unchanged):
    deadline = time.monotonic() + 27
    connector.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    connector.settimeout(wire.remaining(deadline))
    connector.connect(str(wire.SOCKET))
    peer = connector.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, wire.CREDS.size)
    need(wire.CREDS.unpack(peer) == (1, 0, 0), "Expected the root systemd listener")
    sender, ready = wire.receive(connector, deadline)
    need(sender[2] == 0 and ready["kind"] == "live_ready" and ready["boot"] == boot,
         "Expected the root worker's live baseline for this boot")
    worker = os.pidfd_open(sender[0])
    try:
        def verify_worker():
            # The shared helper can run two systemctl commands, each with a 5s timeout.
            need(wire.remaining(deadline) > 10, "Insufficient budget to verify the installed worker")
            endpoint = wire.inspect_worker(sender)
            need(not select.select([worker], [], [], 0)[0], "The pinned worker exited")
            wire.remaining(deadline)
            return endpoint

        endpoint = verify_worker()
        live = report(ready["frame"], 1)
        check_live(live, sources, account)
        held = unchanged()
        need(not acquire(lock), "The live worker did not retain its shared lock")
        release_nonce, evidence_nonce = (list(secrets.token_bytes(16)) for _ in range(2))
        need(any(release_nonce) and any(evidence_nonce) and release_nonce != evidence_nonce,
             "Expected distinct nonzero challenges")
        challenge = {"version": 1, "boot": boot, "watcher": ready["watcher"], "owner": account.pw_uid,
                     "sources": sources, "held": held, "flushed": 1, "nonce": release_nonce}

        def send(message):
            connector.settimeout(wire.remaining(deadline))
            connector.sendall(message)

        send(json.dumps({"kind": "release", "request": challenge}).encode() + b"\n")
        returned, released = wire.receive(connector, deadline)
        need(returned == sender and released == {"kind": "released", "echo": challenge},
             "The original worker did not echo the exact release")
        while True:
            delay = min(0.02, wire.remaining(deadline))
            if acquire(lock):
                break
            time.sleep(delay)
        unchanged()
        challenge = {**challenge, "nonce": evidence_nonce}
        send(json.dumps(challenge).encode() + b"\n")
        returned, evidence = wire.receive(connector, deadline)
        need(returned == sender and evidence["kind"] == "evidence" and evidence["echo"] == challenge,
             "The original worker did not echo the exact offline challenge")
        offline = report(evidence["frame"], 2)
        wire.check_offline(offline, sources, account.pw_uid)
        need(offline["revision"] != live["revision"], "Expected a fresh offline report revision")
        need(verify_worker() == endpoint, "The installed worker socket changed")
        unchanged()
        send(b"done\n")
        need(wire.receive(connector, deadline, allow_close=True) == (None, None), "Extra evidence after done")
        wire.wait_exit(worker, deadline)
        unchanged()
        print("PASS same installed worker went from live seq1 under SH to fresh offline seq2 under retained EX",
              flush=True)
        print("PASS exact target, config, boot, listener, lease and terminal worker exit", flush=True)
    finally:
        os.close(worker)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--owner-uid", type=int, required=True)
    parser.add_argument("--container-id", required=True)
    args = parser.parse_args()
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    require_guest()
    need(0 < args.owner_uid < 2**32 - 1 and DIGEST.fullmatch(args.container_id),
         "Use the dedicated owner UID and independently recorded full ID")
    account = pwd.getpwuid(args.owner_uid)
    config = wire.protected_bytes(wire.CONFIG, 256 * 1024)
    sources = selected_config(json.loads(config[1]), account, args.container_id)
    marker = wire.protected_bytes(MARKER, 6)
    override = wire.protected_bytes(Path(wire.DROP_IN), 512)
    command = f"[Service]\nExecStart=\nExecStart={wire.WORKER} --stream-pause-live-exchange-fixture {account.pw_uid}\n"
    need(marker[1] == b"probe\n" and override[1] == command.encode(), "Expected the exact live opt-in and override")
    listener = wire.identity(wire.SOCKET)
    runtime = watcher.socket_identity(account)
    boot = wire.BOOT.read_text().strip()
    check_subject(account, args.container_id)
    lock_path = wire.DOMAIN / f"{account.pw_uid}.lock"
    with (os.fdopen(os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as lock,
          socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connector):
        held = wire.lease_evidence(account.pw_uid, lock)

        def unchanged():
            need(wire.lease_evidence(account.pw_uid, lock) == held
                 and wire.protected_bytes(wire.CONFIG, 256 * 1024) == config
                 and wire.protected_bytes(MARKER, 6) == marker
                 and wire.protected_bytes(Path(wire.DROP_IN), 512) == override
                 and wire.BOOT.read_text().strip() == boot and wire.identity(wire.SOCKET) == listener
                 and watcher.socket_identity(account) == runtime and not os.path.lexists(FIREWALL_SOCKET),
                 "The exact fixture scope changed")
            return held

        unchanged()
        exchange(connector, lock, account, sources, boot, unchanged)


if __name__ == "__main__":
    main()
