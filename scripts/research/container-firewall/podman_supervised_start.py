"""Exercise one explicitly enrolled first start in a fresh, offline QEMU guest."""

import argparse
import json
import os
import re
import secrets
import socket
import stat
import struct
import subprocess
import time
from pathlib import Path

from docker_guard_recovery import (
    ADAPTER, CONFIG, ENV, INVENTORY, PINS, RESTORE, STAGED, check, digest, private, run, save,
)
from measure import IMAGE

LAB = Path("/root/pd138-podman-proof")
ANCHOR = Path("/var/lib/containers/storage/.palladium")
SOCKET = Path("/run/podman/podman.sock")
FIREWALL_SOCKET = Path("/run/palladium/firewall.sock")
FIREWALL_DAEMON = Path("/usr/bin/palladium-firewalld")
INVENTORY_UNIT = "palladium-inventory.socket"
CGROUP = Path("/sys/fs/cgroup")
INSTANCE = "proof-supervised-podman"
EGRESS = "cgroup_inet_egress"
REVISIONS = ("inventory_revision", "rules_revision", "status_revision")
PEER = struct.Struct("iII")
MAX_REPLY = 1024 * 1024


def podman(*args):
    return run("/usr/bin/podman", "--remote=false", *args)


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


def prepare(nonce, parent):
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    RESTORE.mkdir(mode=0o700)
    ANCHOR.mkdir(mode=0o700)
    save(ANCHOR / "store-id", secrets.token_bytes(32))
    name = f"pd138-supervised-{nonce[:12]}"
    run("systemctl", "start", parent)
    podman("network", "create", "--driver=bridge", "--ipv6", name)
    subject = podman(
        "create", "--pull=never", f"--runtime={ADAPTER}", f"--network={name}", f"--name={name}",
        "--ipc=private", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no",
        f"--cgroup-parent={parent}", "--cgroups=no-conmon", IMAGE, "/bin/sleep", "140",
    )
    check(re.fullmatch("[0-9a-f]{64}", subject), "Expected full Podman ID")
    save(CONFIG, {"version": 1, "instances": [{"id": INSTANCE, "owner_uid": 0, "runtime": "podman",
          "socket": str(SOCKET), "bindings": [{"deployment": name, "container_id": subject}]}]})
    rows = json.loads(run(INVENTORY))["workloads"]
    target, = [row["target"] for row in rows if row["instance"] == INSTANCE
               and row["display_name"] == name and row["reason"] == "container_stopped"]
    run(INVENTORY, "--verify-rootful-stopped-binding", "podman", INSTANCE, target["id"], subject)
    # This fixture provisions approvals only for its own newly created test subject.
    assignment = RESTORE / f"{subject}.assignment"
    save(assignment, {"engine": "podman", "instance": INSTANCE, "container_id": subject,
                      "image_id": IMAGE, "target": target, "nonce": list(bytes.fromhex(nonce)),
                      "network": name, "generation": 1, "rule": {"mode": "block", "sites": []}})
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
    hook, = json.loads(execute("bpftool", "-j", "cgroup", "show", str(CGROUP / parent)))
    pin, = [item for item in (PINS / nonce).iterdir() if re.fullmatch("[0-9a-f]{64}", item.name)]
    program = json.loads(execute("bpftool", "-j", "prog", "show", "pinned", str(pin)))
    check(hook["attach_type"] == EGRESS and hook["attach_flags"] == "multi"
          and hook["id"] == program["id"] and program["name"] == "pd_egress",
          "Unexpected parent attachment or pinned program")
    return program["id"]


def wait_result(unit, path):
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        status = dict(line.split("=", 1) for line in run(
            "systemctl", "show", unit, "--property=MainPID,ExecMainPID,ExecMainStatus,SubState,Result"
        ).splitlines())
        if status["MainPID"] == "0" and status["ExecMainPID"] != "0":
            check(status["Result"] == "success" and status["SubState"] == "exited"
                  and status["ExecMainStatus"] == "0" and path.is_file(), "Missing verified completion")
            return int(status["ExecMainPID"])
        time.sleep(0.5)
    raise RuntimeError("No supervisor result before deadline")


def verify_records(subject, boot, owner, attempt, result):
    private(attempt)
    private(result)
    record = json.loads(attempt.read_bytes())
    receipt = json.loads(result.read_bytes())
    client = receipt["client"]
    check(record["version"] == 2 and record["boot"] == boot and record["id"] == subject
          and record["instance"] == INSTANCE and record["controller"]["owner"]["pid"] == owner
          and all(len(bytes(value)) == 32 and any(value) for value in (
              record["approval"]["persistent"], record["approval"]["live"], record["checksum"]))
          and client["marker"] == [attempt.stat().st_dev, attempt.stat().st_ino]
          and bytes(client["digest"]).hex() == digest(attempt), "Unrelated launch result")
    for phase in ("client", "create", "created", "start", "started"):
        path = STAGED / f"{subject}.podman-{phase}"
        private(path)
        expected = client if phase in ("client", "create") else receipt
        check(json.loads(path.read_bytes()) == expected, "Unexpected phase record")
    check(not os.path.lexists(STAGED / f"{subject}.podman-delete"), "Unexpected cleanup")
    return receipt


def identity(path):
    entry = path.stat()
    return [entry.st_dev, entry.st_ino]


def verify_monitor(unit, receipt):
    monitor = receipt["monitor"]
    pid = monitor["pid"]
    proc = Path(f"/proc/{pid}")
    members = (CGROUP / "system.slice" / unit / "cgroup.procs").read_text().splitlines()
    check(pid > 1 and members == [str(pid)] and identity(proc) == monitor["directory"]
          and (proc / "exe").samefile("/usr/bin/conmon"), "Unexpected surviving conmon")


def verify_child(subject, parent, receipt, program):
    child = CGROUP / parent / f"libpod-{subject}.scope/container"
    record, = json.loads(podman("inspect", "--type=container", subject))
    state = record["State"]
    pid = state["Pid"]
    proc = Path(f"/proc/{pid}")
    check(record["Id"] == subject and state["Running"] is True and pid > 1
          and receipt["process"] == [pid, proc.stat().st_ino, child.stat().st_ino],
          "Unexpected running init")
    expected = f"0::/{child.relative_to(CGROUP)}\n"
    check((proc / "cgroup").read_text() == expected and identity(proc / "ns/net") == receipt["network"],
          "Incorrect init cgroup or network namespace")
    effective = json.loads(run("bpftool", "-j", "cgroup", "show", str(child), "effective"))
    check([entry["id"] for entry in effective if entry["attach_type"] == EGRESS] == [program],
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
    check(seconds > 0, "Inventory restart trial exceeded its deadline")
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


def public_read(pid, operation, deadline=None):
    reply = public_request(pid, operation, deadline)
    check(reply.get("ok") is True and isinstance(reply.get("result"), dict), "Firewall read failed")
    return reply["result"]


def public_sample(pid, target, deadline=None):
    def revisions(result):
        return tuple(result.get(key) for key in REVISIONS)

    capabilities = public_read(pid, "capabilities", deadline)
    stamps = revisions(capabilities["revisions"])
    if "container" not in capabilities["workload_kinds"] or not all(
        isinstance(item, str) and item for item in stamps
    ):
        return None
    workloads = public_read(pid, "workloads", deadline)
    rules = public_read(pid, "rules", deadline)
    later = public_read(pid, "capabilities", deadline)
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
        return None
    incarnation = row["incarnation"]
    check(isinstance(incarnation, str), "Expected a live public incarnation")
    watcher, _, stamp = incarnation.partition(":")
    check(row["coverage"] == "unsupported" and row["reason"] == "first_packet_unverified"
          and watcher and watcher == stamps[0].partition(":")[0] and re.fullmatch("[0-9a-f]{64}", stamp),
          "Expected unsupported coverage on the live enrolled public workload")
    return stamps, incarnation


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


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--installed-status", action="store_true", help="compare installed public reads")
    parser.add_argument("--inventory-restart", action="store_true", help="test an installed inventory reconnect")
    args = parser.parse_args()
    if args.inventory_restart and not args.installed_status:
        parser.error("--inventory-restart requires --installed-status")
    require_guest()
    pid = daemon_pid() if args.installed_status else None
    os.umask(0o077)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    nonce = secrets.token_hex(16)
    parent = f"palladium{nonce}.slice"
    subject = prepare(nonce, parent)
    target = staged_target(subject) if pid is not None else None
    attempt = RESTORE / f"{subject}.attempt"
    result = RESTORE / f"{subject}.podman-result"
    run(ADAPTER, "podman-install-guard", boot, subject)
    program = pinned(parent, nonce)
    run(ADAPTER, "podman-observe-init", subject, refused=True)
    run(ADAPTER, "arm", subject, refused=True)
    run(ADAPTER, "podman-supervised-start", boot, subject, refused=True)
    check(not os.path.lexists(attempt) and not os.path.lexists(result)
          and set(STAGED.iterdir()) == {STAGED / f"{subject}.json"}
          and "populated 0" in (CGROUP / parent / "cgroup.events").read_text().splitlines(),
          "Direct request changed the stopped fixture")
    unit = f"palladium-podman-{subject}.service"
    inventory_deadline = time.monotonic() + 120
    run("systemd-run", f"--unit={unit}", "--property=Type=exec", "--property=RemainAfterExit=yes",
        "--property=Delegate=no", "--property=Restart=no", ADAPTER, "podman-supervised-start", boot, subject)
    owner = wait_result(unit, result)
    receipt = verify_records(subject, boot, owner, attempt, result)
    original = (digest(attempt), digest(result))
    verify_monitor(unit, receipt)
    verify_child(subject, parent, receipt, program)
    public = wait_public_sample(pid, target) if pid is not None else None
    observed = run(ADAPTER, "podman-observe-init", subject)
    check(observed.startswith("init_guard_observed "), "Expected a positive live init snapshot")
    if pid is not None:
        check(public_sample(pid, target) == public, "Public view changed during private observation")
    check(original == (digest(attempt), digest(result)), "Observation modified the supervised records")
    run(ADAPTER, "arm", subject, refused=True)
    run(ADAPTER, "podman-install-guard", boot, subject, refused=True)
    run(ADAPTER, "podman-supervised-start", boot, subject, refused=True)
    check(original == (digest(attempt), digest(result)) and pinned(parent, nonce) == program,
          "Duplicate requests changed the records or guard")
    verify_records(subject, boot, owner, attempt, result)
    verify_child(subject, parent, receipt, program)

    pin, = [path for path in (PINS / nonce).iterdir() if re.fullmatch("[0-9a-f]{64}", path.name)]
    unavailable = pin.with_name("unavailable")
    # Keep the effective guard attached while its required observation evidence is missing.
    pin.rename(unavailable)
    try:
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
    finally:
        unavailable.rename(pin)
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
