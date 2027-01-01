"""Verify one installed rootless Podman OCI create or a same-ID refusal in a fresh offline QEMU guest."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
import hashlib
import http.client
import importlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import time

pause = importlib.import_module("rootless-pause")
base = importlib.import_module("rootless-precreated")
owners, check, run, identity = base.owners, pause.check, pause.command, base.identity
ASSIGNMENTS = pause.ROOT / "assignments"
TEST = "linux::netns_probe::present::init::"
INVENTORY_TEST = "linux::netns_probe::present::stopped::observe_stopped_podman_inventory"
INVENTORY_CASES = ("inventory-native", "inventory-local", "inventory-compat", "inventory-diagnostic", "inventory-watch")
NATIVE_BINDING_PROBE = Path("/usr/lib/palladium/native-stopped-binding-test")
LOCAL_BINDING_TEST = "inventory::runtime::podman_stopped::owner_local_inspect_matches_protected_binding"
NATIVE_BINDING_TEST = "inventory::runtime::podman_stopped::stock_native_list_matches_protected_binding"


def pin(stack, path, flags=os.O_PATH):
    fd = os.open(path, flags | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    return fd


def inactive(owner):
    for unit in ("podman.socket", "podman.service"):
        check(owners.unit_account(owner, "show", unit, "-p", "ActiveState", "--value") == "inactive",
              f"Requires an inactive user {unit}")


class Listener:
    """A directly bound API. Its actual user scope is evidence of placement only."""

    def __init__(self, stack, owner, address, *, fixture_runtime=False):
        self.address = address
        self.uid, self.gid = owner.pw_uid, owner.pw_gid
        runtime = Path(f"/run/user/{self.uid}")
        directory = address.parent
        directory.mkdir(mode=0o700)
        parent = pin(stack, directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        check(os.fstat(parent).st_uid == 0, "Expected a new controller directory")
        os.fchown(parent, self.uid, self.gid)
        unit = f"pd137api{secrets.token_hex(8)}.service"
        run("systemd-run", "--system", f"--unit={unit}", "--service-type=exec", "--property=Delegate=no",
            "--property=UMask=0077", f"--property=User={self.uid}", f"--property=Group={self.gid}",
            "/usr/bin/env", "-i", f"HOME={owner.pw_dir}", f"USER={owner.pw_name}", f"LOGNAME={owner.pw_name}",
            "PATH=/usr/bin:/usr/sbin", f"XDG_RUNTIME_DIR={runtime}", f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus",
            "/usr/bin/podman", *([f"--runtime={owners.WRAPPER}"] if fixture_runtime else []),
            "system", "service", "--time=0", f"unix://{address}")
        stack.callback(run, "systemctl", "--system", "stop", unit)
        owners.wait_until(address.is_socket, "Podman did not bind the selected socket")
        os.fchown(parent, 0, 0)
        os.fchmod(parent, 0o700)
        info = address.lstat()
        check(stat.S_ISSOCK(info.st_mode) and info.st_uid == self.uid and info.st_nlink == 1
              and not info.st_mode & 0o002, "Unexpected API socket")
        self.ctime = info.st_ctime_ns
        fields = run("systemctl", "--system", "show", unit, "--all", "-p", "MainPID,ActiveState,Delegate,PAMName")
        details = dict(line.split("=", 1) for line in fields.splitlines())
        check(details["ActiveState"] == "active" and details["Delegate"] == "no" and details["PAMName"] == "",
              "Unexpected direct listener service")
        self.pid = int(details["MainPID"])
        check(self.pid > 1, "Missing listener PID")
        self.pidfd = os.pidfd_open(self.pid)
        stack.callback(os.close, self.pidfd)
        self.process = base.PROC / str(self.pid)
        self.scope = f"/user.slice/user-{self.uid}.slice/user@{self.uid}.service/user.slice/podman-{self.pid}.scope"
        group = base.CGROUP / self.scope[1:]
        self.files = {path: pin(stack, path) for path in (runtime, address, self.process, group, Path("/usr/bin/podman"))}
        self.files[directory] = parent
        self.group = identity(group)
        with self.connect():
            print("Direct Podman listener", self.pid, self.group, flush=True)

    def verify(self):
        for path, fd in self.files.items():
            check(identity(path) == tuple(pause.identity(os.fstat(fd))), "A retained listener object changed")
        check(stat.S_IMODE(pause.protected(self.address.parent, True).st_mode) == 0o700
              and self.address.lstat().st_ctime_ns == self.ctime, "API socket or controller changed")
        status = (self.process / "status").read_text().splitlines()
        check(next(line for line in status if line.startswith("Uid:")).split()[1:] == [str(self.uid)] * 4
              and identity(self.process / "exe") == identity(Path("/usr/bin/podman"))
              and (self.process / "cgroup").read_text() == f"0::{self.scope}\n"
              and not select.select([self.pidfd], [], [], 0)[0], "Listener process changed")

    def connect(self):
        self.verify()
        wire = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        wire.settimeout(20)
        wire.connect(f"/proc/self/fd/{self.files[self.address]}")
        peer = struct.unpack("3i", wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        check(peer == (self.pid, self.uid, self.gid), "Wrong API peer credentials")
        self.verify()
        return wire

    def stopped(self):
        self.verify()
        directory = self.process / "task"
        tasks = set(directory.iterdir())
        return (directory / str(self.pid) in tasks
                and all(re.search(r"^State:\s+T ", (task / "status").read_text(), re.MULTILINE) for task in tasks)
                and tasks == set(directory.iterdir()))


@dataclass(frozen=True)
class Subject:
    container: str
    nonce: str
    group: Path
    mounted: Path
    network: tuple
    installed: tuple
    assignment: Path
    target: str
    keeper: int

    def verify(self):
        check(not any(os.path.lexists(self.assignment.with_suffix(ext)) for ext in (".armed", ".created")),
              "Unexpected ordinary permit")
        check(base.verify_program(self.group, self.nonce) == self.installed
              and base.guest.hook_stats(self.nonce) == [0] * 8, "Unexpected guard change or traffic")


def create_in_reservation(selected, path, network, name, unit):
    private = {"nsmode": "private"}
    payload = json.dumps({
        "name": name, "image": base.IMAGE, "command": ["/bin/true"],
        "netns": {"nsmode": "path", "value": str(path)}, "cgroup_parent": unit,
        "cgroups_mode": "no-conmon", "cap_drop": ["ALL"], "privileged": False,
        "no_new_privileges": True, "restart_policy": "no", "remove": False,
        "publish_image_ports": False, "image_volume_mode": "ignore",
        "pidns": private, "ipcns": private, "utsns": private, "cgroupns": private,
    }).encode()
    check(not base.members(network), "Reserved namespace has a member before create")
    with selected.connect() as wire:
        reply = api_request(wire, "POST", "/v5.4.2/libpod/containers/create", payload)
        response = reply.read(1025)
        check(reply.status == 201 and reply.headers.get_all("Libpod-API-Version") == ["5.4.2"]
              and reply.headers.get_all("Server") == ["Libpod/5.4.2 (linux)"] and len(response) <= 1024, f"Unexpected native create response {reply.status}")
    fields = json.loads(response, object_pairs_hook=tuple)
    check(isinstance(fields, tuple) and len(fields) == 2, "Invalid native create receipt")
    receipt = dict(fields)
    check(set(receipt) == {"Id", "Warnings"} and receipt["Warnings"] == [], "Invalid native create receipt")
    cid = receipt["Id"]
    check(isinstance(cid, str) and re.fullmatch(r"[a-f0-9]{64}", cid), "Invalid native create ID")
    check(not base.members(network), "Native create left a member in the reserved namespace")
    return cid


def prepare(stack, owner, keeper, path, network, selected, local, *, native_create=False):
    uid, nonce = owner.pw_uid, path.parent.name
    unit = f"palladium{nonce}.slice"
    owners.unit_account(owner, "start", unit)
    group = base.CGROUP / f"user.slice/user-{uid}.slice/user@{uid}.service" / unit
    check(owners.unit_account(owner, "show", unit, "-p", "ControlGroup", "--value") == f"/{group.relative_to(base.CGROUP)}",
          "Unexpected user slice")
    name = f"pd137init{nonce}"
    if native_create:
        cid = create_in_reservation(selected, path, network, name, unit)
    else:
        cid = owners.podman(owner, "create", "--pull=never", f"--name={name}", f"--runtime={owners.WRAPPER}",
                            f"--network=ns:{path}", f"--cgroup-parent={unit}", "--cap-drop=ALL",
                            "--security-opt=no-new-privileges", "--ipc=private", "--restart=no",
                            "--cgroups=no-conmon", base.IMAGE, "/bin/true")
    check(re.fullmatch(r"[a-f0-9]{64}", cid), "Expected a new full container ID")
    pause.verify_stopped(partial(owners.podman, owner), cid, path)
    if native_create:
        runtime = owners.podman(owner, "--remote=false", "inspect", "--type", "container",
                                "--format={{.OCIRuntime}}", cid)
        check(runtime == owners.WRAPPER, "Unexpected stopped runtime")
        check(not base.members(network), "Owner-local inspect changed namespace membership")
        print("PASS native create and owner-local inspect preserved the exact empty retained namespace", flush=True)
    pause.inventory(stack, owner, cid)
    if local:
        pause.inventory(stack, owner, cid, pause.ROOT / "native-stopped-binding.json")
        target = fixture_target(selected)
    else:
        target = pause.observed_target(name, uid)
    assignment = ASSIGNMENTS / f"{uid}-{cid}.json"
    plan = {"engine": "podman", "owner_uid": uid, "home": owner.pw_dir, "container_id": cid,
            "target": {"kind": "container", "id": target}, "nonce": list(bytes.fromhex(nonce)),
            "generation": 1, "rule": {"mode": "limit", "sites": ["10.211.0.0/24", "fdab::2"]}}
    pause.private_json(stack, assignment, plan)
    run(owners.WRAPPER, "install", str(uid), cid)
    mounted = base.process_view(owner, keeper) / str(path)[1:]
    return Subject(cid, nonce, group, mounted, network, base.verify_program(group, nonce), assignment, target, keeper)


def request(wire, cid, method, operation, status):
    reply = api_request(wire, method, f"/v5.4.2/libpod/containers/{cid}/{operation}")
    check(reply.status == status, f"Unexpected {operation} response {reply.status}")
    return reply


def api_request(wire, method, resource, payload=b""):
    content_type = "Content-Type: application/json\r\n" if payload else ""
    wire.sendall((f"{method} {resource} HTTP/1.1\r\nHost: localhost\r\n"
                  f"Content-Length: {len(payload)}\r\n{content_type}"
                  "Connection: close\r\n\r\n").encode() + payload)
    reply = http.client.HTTPResponse(wire)
    reply.begin()
    return reply


def positive(owner, witness, selected, subject, selection):
    output, _ = witness.communicate(input=json.dumps(selection).encode(), timeout=100)
    complete_init(owner, witness, selected, subject, output)


def local_inspect_exchange(owner, witness, subject, selection, *, refuse=False):
    witness.stdin.write(json.dumps(selection).encode() + b"\n")
    witness.stdin.flush()
    marker(witness, b"PALLADIUM_LOCAL_INSPECT")
    command = partial(owners.podman, owner)
    row, = json.loads(command("--remote=false", "inspect", "--type", "container", subject.container))
    # The witness uses a bounded control message. Include every field the independent verifier checks.
    fields = {key: row[key] for key in ("Id", "Image", "Created")}
    fields["HostConfig"] = {"NetworkMode": row["HostConfig"]["NetworkMode"]}
    fields["State"] = {key: row["State"][key] for key in ("Status", "Pid", "Running", "StartedAt")}
    if refuse:
        fields["Id"] = "a" * 64 if subject.container != "a" * 64 else "b" * 64
    data = json.dumps({"image": base.IMAGE, "row": [fields]}).encode() + b"\n"
    check(len(data) <= 4096, "Owner-local verification evidence exceeded the witness limit")
    return data


def local_init(owner, witness, selected, subject, selection, path, *, refuse):
    data = local_inspect_exchange(owner, witness, subject, selection, refuse=refuse)
    output, _ = witness.communicate(input=data, timeout=100)
    if refuse:
        print(output.decode(errors="replace"), end="", flush=True)
        check(witness.returncode != 0 and b"PALLADIUM_LOCAL_REFUSED_ID" in output.splitlines()
              and b"PALLADIUM_INIT " not in output, "Expected the exact stopped binding refusal before init")
        pause.verify_stopped(partial(owners.podman, owner), subject.container, path)
        check(not base.members(subject.network), "Unexpected reserved namespace member after refusal")
        print("PASS refused mismatched owner-local response before init", flush=True)
        return
    complete_init(owner, witness, selected, subject, output, local=True)


def complete_init(owner, witness, selected, subject, output, local=False):
    print(output.decode(errors="replace"), end="", flush=True)
    check(witness.returncode == 0, "Installed wrapper init failed")
    matched, = re.findall(rb"PALLADIUM_INIT (\d+) (\d+)", output)
    init, parent = map(int, matched)
    confirm_init(owner, selected, subject, init, parent, local=local)


def confirm_init(owner, selected, subject, init, parent, local=False):
    cid = subject.container
    rows = []
    if not local:
        with selected.connect() as wire:
            rows.append(json.loads(request(wire, cid, "GET", "json", 200).read(2 * 1024 * 1024)))
    sample, = json.loads(owners.podman(owner, "--remote=false", "inspect", "--type", "container", cid))
    rows.append(sample)
    base.check_init(owner, subject, init)
    if local:
        check(base.members(subject.network) == {(init, init)}, "Unexpected reserved namespace membership after local inspect")
    status = (base.PROC / str(init) / "status").read_text()
    check(int(re.search(r"^PPid:\s+(\d+)$", status, re.MULTILINE)[1]) == parent
          and identity(base.PROC / str(parent) / "exe") == identity(Path("/usr/bin/conmon")), "Wrong init parent")
    expected = f"/run/user/{owner.pw_uid}/containers/overlay-containers/{cid}/userdata/conmon.pid"
    for row in rows:
        state = row["State"]
        check(row["Id"] == cid and state["Status"] == "initialized" and state["Pid"] == init
              and state["Running"] is False and state["ConmonPid"] == parent and row["ConmonPidFile"] == expected,
              "Inspect did not confirm the stopped init and its conmon")
    check(owners.user_run(owner, "/usr/bin/head", "-c", "32", "--", expected, timeout=4) == str(parent),
          "Unexpected conmon pidfile")
    print("PASS guarded stopped init and matching owner-local conmon" if local
          else "PASS guarded stopped init and matching local and remote conmon", flush=True)


def marker(witness, name):
    check(pause.announcement(witness, name) == b"", "Unexpected fixture handshake")
    print(name.decode(), flush=True)


def transport(owner, witness, selected, subject, selection, retained, *, local=False):
    def report(line):
        witness.stdin.write(line + b"\n")
        witness.stdin.flush()

    def routes(expected):
        # Enter the retained network only, keeping the trusted host mount view.
        check(identity(handle) == subject.network and identity(subject.mounted) == subject.network,
              "Reserved network changed")
        links = json.loads(run("nsenter", f"--net={handle}", "--", "ip", "-j", "link", "show"))
        actual = {link["ifname"] for link in links if link["ifname"] != "lo"}
        check(actual == ({expected} if expected else set()) and base.receiver_routes(handle) == {expected},
              "Unexpected TAP or receiver routes")
        check(all(owners.counters(side) == [0] * 8 for side in (0, 1)), "Unexpected receiver traffic")
        subject.verify()

    handle = Path(f"/proc/{os.getpid()}/fd/{retained}")
    if local:
        witness.stdin.write(local_inspect_exchange(owner, witness, subject, selection))
        witness.stdin.flush()
    else:
        report(json.dumps(selection).encode())
    init, parent = map(int, pause.announcement(witness, b"PALLADIUM_INIT ").split())
    confirm_init(owner, selected, subject, init, parent, local=local)
    routes(None)
    with ExitStack() as stack:
        tap = "pdt" + subject.nonce[:12]
        helper = base.pasta(stack, owner, subject, init, pinned_init=True)
        report(str(helper.pid).encode())
        marker(witness, b"PALLADIUM_TAP_HELD")
        routes(tap)
        base.check_init(owner, subject, init)
        check(helper.poll() is None, "Supervised helper exited during verification")
        report(b"ROUTES_VERIFIED")
        marker(witness, b"PALLADIUM_REAP")
        check(helper.poll() is None, "Supervised helper exited before the removal trial")
    routes(None)
    output, _ = witness.communicate(input=b"REAPED\n", timeout=35)
    print(output.decode(errors="replace"), end="", flush=True)
    check(witness.returncode == 0 and b"PALLADIUM_HELPER_GONE" in output, "Original helper identity survived exit")
    confirm_init(owner, selected, subject, init, parent, local=local)
    print("PASS supervised pasta TAP and dual-stack routes removed, guarded init still stopped", flush=True)


def negative(witness, selected, foreign, subject, selection):
    witness.stdin.write(json.dumps(dict(selection, foreign=foreign.pid)).encode() + b"\n")
    witness.stdin.flush()
    marker(witness, b"PALLADIUM_FREEZE")
    selected.verify()
    signal.pidfd_send_signal(selected.pidfd, signal.SIGSTOP)
    try:
        deadline = time.monotonic() + 8
        while not selected.stopped():
            check(time.monotonic() < deadline, "Not all listener tasks stopped")
            time.sleep(0.025)
        witness.stdin.write(b"FROZEN\n")
        witness.stdin.flush()
        marker(witness, b"PALLADIUM_PENDING")
        with foreign.connect() as wire:
            check(selected.stopped(), "Listener resumed before foreign request")
            request(wire, subject.container, "POST", "init", 500)
            marker(witness, b"PALLADIUM_FOREIGN_REFUSED")
        check(selected.stopped() and not base.members(subject.network), "Unexpected resume or init")
        subject.verify()
    finally:
        signal.pidfd_send_signal(selected.pidfd, signal.SIGCONT)
    output, _ = witness.communicate(timeout=30)
    print(output.decode(errors="replace"), end="", flush=True)
    check(witness.returncode == 0 and b"PALLADIUM_LATE_REFUSED" in output and b"PALLADIUM_INIT " not in output
          and not base.members(subject.network), "Delayed init did not fail cleanly")
    print("PASS same-ID foreign callback and delayed selected init refused", flush=True)


def pin_binding_probe(stack, expected_digest):
    pause.protected(NATIVE_BINDING_PROBE.parent, True)
    fd = pin(stack, NATIVE_BINDING_PROBE, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    meta = os.fstat(fd)
    check(stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0 and meta.st_nlink == 1
          and stat.S_IMODE(meta.st_mode) == 0o700, "Expected the root-private inventory test executable")
    with os.fdopen(os.dup(fd), "rb") as binary:
        check(hashlib.file_digest(binary, "sha256").hexdigest() == expected_digest,
              "Installed inventory test executable does not match the requested SHA256")
    return fd


def verify_native_binding(owner, fd, cid, data, *, test=NATIVE_BINDING_TEST):
    with ExitStack() as stack:
        pause.inventory(stack, owner, cid, pause.ROOT / "native-stopped-binding.json")
        result = subprocess.run((f"/proc/self/fd/{fd}", "--ignored", "--exact", test),
                                input=data, capture_output=True, pass_fds=(fd,), timeout=15,
                                env={"PATH": "/usr/bin:/usr/sbin"})
        success = f"test {test} ... ok".encode()
        check(result.returncode == 0 and success in result.stdout.splitlines(),
              "The native response did not pass the exact stopped-binding test")
    print("PASS native bytes matched the protected binding and mismatched ID was refused", flush=True)


def fixture_target(selected):
    values = ("palladium.inventory.v1", "podman", pause.INSTANCE, selected.uid,
              str(selected.address), ("bound", "reservation-proof", None))
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def diagnose_native_binding(selected, cid):
    target = fixture_target(selected)
    wrong_target = "b" * 64 if target == "a" * 64 else "a" * 64
    wrong_id = "b" * 64 if cid == "a" * 64 else "a" * 64
    with ExitStack() as stack:
        pause.inventory(stack, pwd.getpwuid(selected.uid), cid)
        for expected, gid, pid, binding_target, container in (
            (0, selected.gid, selected.pid, target, cid),
            (1, selected.gid + 1, selected.pid, target, cid),
            (1, selected.gid, os.getpid(), target, cid),
            (1, selected.gid, selected.pid, wrong_target, cid),
            (1, selected.gid, selected.pid, target, wrong_id),
        ):
            result = owners.result(pause.INVENTORY, "--diagnose-rootless-podman-stopped", str(selected.uid),
                                   str(gid), str(pid), pause.INSTANCE, binding_target, container, timeout=15)
            check(result.returncode == expected and not result.stdout and not result.stderr,
                  "Native diagnostic returned an unexpected status or output")
    print("PASS status-only diagnostic accepted the stopped binding and refused wrong credentials and binding", flush=True)


def observe_watcher(selected, cid, name, sample):
    with ExitStack() as stack:
        pause.inventory(stack, pwd.getpwuid(selected.uid), cid)
        with selected.connect():
            check(not sample("before_watch_refresh"), "The selected listener was already in the reserved namespace")
        watcher = pause.child(stack, pause.INVENTORY, "--watch", stderr=subprocess.DEVNULL)
        raw = pause.announcement(watcher, b"")
        watcher.terminate()
        parked = sample("after_watch_report")
        check(watcher.wait(timeout=5) == -signal.SIGTERM, "The ordinary inventory watcher did not stop cleanly")
        with selected.connect():
            pass

    report = json.loads(raw)
    endpoints = report["endpoints"]
    check(set(endpoints) == {pause.INSTANCE}, "The watcher did not report the single configured endpoint")
    status = endpoints[pause.INSTANCE]
    row, = report["workloads"]
    check(row["instance"] == pause.INSTANCE and row["runtime"] == "podman" and row["owner_uid"] == selected.uid
          and row["target"] == {"kind": "container", "id": fixture_target(selected)} and row["incarnation"] is None,
          "The watcher did not report the exact configured binding")
    check((status, row["reason"], row["display_name"]) in (
        ("online", "container_stopped", name), ("offline", "runtime_offline", "reservation-proof"),
    ), "Unexpected watcher outcome for the stopped fixture")
    print("PALLADIUM_INVENTORY_WATCH", status, row["reason"], "leader_parked", parked, flush=True)


def observe_inventory(podman, unrelated, selected, witness, evidence, path, retained, case, verify_binding):
    check(not podman("ps", "--all", "--quiet", "--no-trunc"), "Requires empty owner inventory")
    token = path.parent.name
    name = f"pd137inventory{token}"
    label = "org.palladium.fixture.inventory"
    cid = podman("create", "--pull=never", f"--name={name}", f"--label={label}={token}",
                 f"--runtime={owners.WRAPPER}", f"--network=ns:{path}", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--ipc=private", "--restart=no", base.IMAGE, "/bin/true")
    check(re.fullmatch(r"[a-f0-9]{64}", cid), "Expected a stopped fixture container ID")
    network = tuple(evidence["network"])
    host = identity(Path("/proc/self/ns/net"))
    ns = selected.process / "ns"
    owner_path = selected.process / "root" / str(path)[1:]

    def verify_view():
        selected.verify()
        check(list(identity(ns / "user")) == evidence["user"] and list(identity(ns / "mnt")) == evidence["mount"]
              and tuple(pause.identity(os.fstat(retained))) == identity(owner_path) == network,
              "Selected listener's namespace view changed")

    def sample(stage):
        verify_view()
        leader = identity(ns / "net")
        tasks = base.members(network)
        check(identity(ns / "net") == leader, "Selected leader changed network namespace during sample")
        verify_view()
        print("PALLADIUM_INVENTORY_SAMPLE", case, stage, "pid", selected.pid, "net", leader,
              "target", network, "members", len(tasks), sorted(tasks)[:4], flush=True)
        parked = leader == network and tasks == {(selected.pid, selected.pid)}
        check(parked or (leader == host and not tasks), "Unexpected reserved namespace members")
        return parked

    def get(resource, stage, first=False):
        with selected.connect() as wire:
            parked_before = sample("before" if first else f"before_{stage}")
            if first:
                check(not parked_before, "The selected listener was already in the reserved namespace")
            limit = 2 * 1024 * 1024
            reply = api_request(wire, "GET", resource)
            check(reply.status == 200, f"Unexpected {resource} response {reply.status}")
            data = reply.read(limit + 1)
            parked = sample(f"after_{stage}")
        check(len(data) <= limit, "Inventory response exceeded the fixture limit")
        return json.loads(data), parked, data

    if case == "inventory-watch":
        observe_watcher(selected, cid, name, sample)
    elif case == "inventory-diagnostic":
        check(not sample("before_diagnostic"), "The selected listener was already in the reserved namespace")
        diagnose_native_binding(selected, cid)
        check(not sample("after_diagnostic"), "The diagnostic left the listener in the reserved namespace")
    elif case == "inventory-local":
        check(not sample("before_local"), "The selected listener was already in the reserved namespace")
        data = podman("--remote=false", "inspect", "--type", "container", cid)
        check(not sample("after_local"), "The local inspect changed namespace membership")
        verify_binding(cid, json.dumps({
            "target": fixture_target(selected),
            "image": base.IMAGE,
            "path": str(path),
            "row": json.loads(data),
        }).encode(), test=LOCAL_BINDING_TEST)
    elif case == "inventory-native":
        rows, parked, data = get("/v5.4.2/libpod/containers/json?all=true&namespace=false&size=false&sync=true",
                                 "sync_list", first=True)
        row, = rows
        state, pid = row.get("State"), row.get("Pid")
        print("PALLADIUM_INVENTORY_STATE", case, repr(state), repr(pid), "fields", sorted(row), flush=True)
        check(row["Id"] == cid and row["Names"] == [name] and row["Labels"][label] == token
              and row["ImageID"].removeprefix("sha256:") == base.IMAGE and row["Pod"] == ""
              and row["IsInfra"] is False and state == "created" and type(pid) is int and pid == 0,
              "Native inventory did not confirm the exact stopped non-pod subject")
        check(not parked, "Native inventory left the listener in the reserved namespace")
        if verify_binding is not None:
            verify_binding(cid, data)
    else:
        get("/version", "version", first=True)
        rows, _, _ = get("/v1.41/containers/json?all=1", "compat_list")
        summary, = rows
        check(summary["Id"] == cid, "Compatibility list did not return the exact subject")
        row, _, _ = get(f"/v1.41/containers/{cid}/json", "compat_inspect")
        state = row["State"]
        print("PALLADIUM_INVENTORY_STATE", case, repr(state["Status"]), repr(state["Pid"]), flush=True)
        check(row["Id"] == cid and row["Name"].removeprefix("/") == name and row["Config"]["Labels"][label] == token
              and row["Image"].removeprefix("sha256:") == base.IMAGE
              and row["HostConfig"]["NetworkMode"] == f"ns:{path}" and state["Status"] == "created"
              and type(state["Pid"]) is int and state["Pid"] == 0 and state["Running"] is False,
              "Compatibility inspect did not confirm the exact stopped subject")

    pause.same_views(podman, unrelated, path, evidence)
    pause.verify_stopped(podman, cid, path)
    podman("rm", cid, timeout=15)
    output, _ = witness.communicate(input=b"OBSERVED\n", timeout=10)
    print(output.decode(errors="replace"), end="", flush=True)
    check(witness.returncode == 0, "The reserved namespace changed during inventory observation")
    print("PASS stopped Podman inventory observation", case, flush=True)


def trial(owner, other, case, binding_digest=None):
    podman, unrelated = partial(owners.podman, owner), partial(owners.podman, other)
    before = unrelated("ps", "--all", "--quiet", "--no-trunc")
    local = case in ("init-local", "init-local-refusal", "transport-local", "transport-local-native")
    with_transport = case in ("transport", "transport-local", "transport-local-native")
    init_cases = {"init": "guarded_podman_init", "init-local": "guarded_podman_local_init",
                  "init-local-refusal": "guarded_podman_local_init",
                  "foreign": "refuses_foreign_init", "transport": "stopped_transport",
                  "transport-local": "stopped_local_transport", "transport-local-native": "stopped_local_transport"}
    test = INVENTORY_TEST if case in INVENTORY_CASES else TEST + init_cases[case]
    with ExitStack() as stack, ExitStack() as probes:
        verify_binding = None
        if binding_digest is not None and not local:
            verify_binding = partial(verify_native_binding, owner, pin_binding_probe(stack, binding_digest))
        if with_transport:
            owners.setup_receiver(stack)
        keeper = pause.keeper(stack, owner)
        selected = Listener(stack, owner, owners.runtime_socket(owner), fixture_runtime=case == "transport-local-native")
        witness, evidence, path = pause.reserve(stack, probes, owner, keeper, test)
        pause.same_views(podman, unrelated, path, evidence)
        view = base.process_view(owner, selected.pid)
        network = tuple(evidence["network"])
        retained = pin(stack, view / str(path)[1:])
        check(tuple(pause.identity(os.fstat(retained))) == network
              and list(identity(view.parent / "ns/mnt")) == evidence["mount"]
              and list(identity(view.parent / "ns/user")) == evidence["user"], "API and pause views differ")
        if case in INVENTORY_CASES:
            observe_inventory(podman, unrelated, selected, witness, evidence, path, retained, case, verify_binding)
            inactive(owner)
            check(before == unrelated("ps", "--all", "--quiet", "--no-trunc"), "Unrelated inventory changed")
            return
        # A failed proof leaves the assignment and guard for inspection in this disposable guest.
        records = ExitStack()
        subject = prepare(records, owner, keeper, path, network, selected, local,
                          native_create=case == "transport-local-native")
        foreign = Listener(stack, owner, Path("/run") / f"pd137api-{subject.nonce}" / "podman.sock")
        check(foreign.group != selected.group and foreign.pid != selected.pid, "Listener identities collided")
        inactive(owner)
        pause.verify_stopped(podman, subject.container, path)
        subject.verify()
        selection = {"instance": pause.INSTANCE, "container": subject.container,
                     "target": subject.target, "listener": selected.pid}
        if local:
            selection["inventory_probe_sha256"] = list(bytes.fromhex(binding_digest))
        if case == "foreign":
            negative(witness, selected, foreign, subject, selection)
            pause.verify_stopped(podman, subject.container, path)
            run(pause.INVENTORY, "--verify-rootless-stopped-binding", "podman", str(owner.pw_uid),
                pause.INSTANCE, subject.target, subject.container)
        elif with_transport:
            transport(owner, witness, selected, subject, selection, retained, local=local)
        elif local:
            local_init(owner, witness, selected, subject, selection, path,
                       refuse=case == "init-local-refusal")
        else:
            positive(owner, witness, selected, subject, selection)
        selected.verify()
        foreign.verify()
        pause.same_views(podman, unrelated, path, evidence)
        inactive(owner)
        subject.verify()
        check(before == unrelated("ps", "--all", "--quiet", "--no-trunc"), "Unrelated inventory changed")
        podman("rm", "-f", subject.container)
        run(owners.WRAPPER, "retire", str(owner.pw_uid), subject.container)
        records.close()
        owners.unit_account(owner, "stop", f"palladium{subject.nonce}.slice")
    print("PASS no ordinary tickets or egress and unchanged unrelated inventory", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-offline-guest", action="store_true", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--other-owner", required=True)
    init_cases = ("init", "init-local", "init-local-refusal", "foreign", "transport", "transport-local", "transport-local-native")
    parser.add_argument("--case", choices=(*init_cases, *INVENTORY_CASES), required=True)
    parser.add_argument("--native-stopped-test-sha256")
    args = parser.parse_args()
    binding_digest = args.native_stopped_test_sha256
    local_binding_cases = ("inventory-local", "init-local", "init-local-refusal", "transport-local", "transport-local-native")
    if args.case in local_binding_cases and binding_digest is None:
        parser.error(f"--case {args.case} requires --native-stopped-test-sha256")
    if binding_digest is not None and (
        args.case not in ("inventory-native", *local_binding_cases) or not re.fullmatch(r"[a-f0-9]{64}", binding_digest)
    ):
        parser.error("--native-stopped-test-sha256 requires a native or local binding case and a lowercase SHA256 digest")
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    os.chdir("/")
    pause.offline_guest()
    owner, other = (pwd.getpwnam(name) for name in (args.owner, args.other_owner))
    pause.fresh_guest(owner, other)
    check(owner.pw_gid > 0 and not any((link / "device").exists() for link in Path("/sys/class/net").iterdir())
          and all(not json.loads(run("ip", family, "-j", "route", "show", "default")) for family in ("-4", "-6")),
          "Requires an offline guest with no adapter or default route")
    for item in (owners.WRAPPER, owners.GUARD, "/usr/bin/podman", "/usr/bin/conmon", "/usr/bin/env"):
        pause.protected(Path(item), False)
    pause.protected(Path("/run/pd131"), True)
    for store in (ASSIGNMENTS, owners.PIN_ROOT):
        check(stat.S_IMODE(pause.protected(store, True).st_mode) == 0o700 and not any(store.iterdir()),
              "Expected an empty private guard store")
    owners.check_user_manager(owner)
    inactive(owner)
    runtime = owners.runtime_socket(owner).parent.parent
    check(stat.S_ISDIR(runtime.lstat().st_mode) and runtime.lstat().st_uid == owner.pw_uid
          and not os.path.lexists(runtime / "podman")
          and all(not os.path.lexists(pause.ROOT / f"{owner.pw_uid}.{suffix}") for suffix in ("sock", "lock")),
          "Requires a fresh Podman runtime path and absent broker socket and lock")
    check(owners.podman(owner, "--version") == "podman version 5.4.2"
          and owners.podman(owner, "image", "inspect", "--format={{.Id}}", base.IMAGE) == base.IMAGE,
          "Requires stock Podman and pinned image")
    trial(owner, other, args.case, binding_digest)


if __name__ == "__main__":
    main()
