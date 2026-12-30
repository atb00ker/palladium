"""Exercise Docker supervised start or guard-only recovery in a dedicated, disposable QEMU guest."""

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import uuid
from pathlib import Path

from measure import IMAGE

LAB = Path("/root/pd138-docker-proof")
STATE = LAB / "state.json"
CONFIG = Path("/etc/palladium/firewall-inventory.json")
RESTORE = CONFIG.parent / "rootful-restore"
STAGED = Path("/run/palladium-rootful")
PINS = Path("/sys/fs/bpf/palladium")
ADAPTER = "/usr/lib/palladium/palladium-rootful"
INVENTORY = "/usr/bin/palladium-inventory"
INSTANCE = "proof-docker"
ENV = {"HOME": "/root", "PATH": "/usr/sbin:/usr/bin"}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, refused=False, timeout=180):
    result = subprocess.run(
        args, env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout
    )
    check(result.returncode == int(refused), f"Unexpected {Path(args[0]).name} result")
    return result.stdout.strip()


def docker(*args):
    return run("/usr/bin/docker", "--host", "unix:///run/docker.sock", *args)


def private(path, directory=False):
    entry = path.lstat()
    kind = stat.S_ISDIR(entry.st_mode) if directory else stat.S_ISREG(entry.st_mode)
    check(
        kind and entry.st_uid == 0 and stat.S_IMODE(entry.st_mode) == (0o700 if directory else 0o600)
        and (directory or entry.st_nlink == 1),
        "Unsafe fixture state",
    )


def require_guest(prepare):
    check(os.getuid() == os.geteuid() == 0, "Use a root shell in the disposable guest")
    check(run("systemd-detect-virt", "--vm") == "qemu", "Expected a disposable QEMU guest")
    private(LAB, directory=True)
    for path in (STAGED, PINS):
        if os.path.lexists(path):
            private(path, directory=True)
            check(not any(path.iterdir()), "Expected unused boot-local directories")
    parent = CONFIG.parent.lstat()
    check(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022,
          "Unsafe configuration directory")
    if prepare:
        check(not any(LAB.iterdir()) and not os.path.lexists(CONFIG)
              and not os.path.lexists(RESTORE), "Use a fresh guest without existing records")
    else:
        private(STATE)
        private(CONFIG)
        private(RESTORE, directory=True)
    for name in (ADAPTER, INVENTORY, "/usr/lib/palladium/egress.o", "/usr/sbin/bpftool"):
        entry = Path(name).lstat()
        check(stat.S_ISREG(entry.st_mode) and entry.st_uid == 0 and not entry.st_mode & 0o022,
              "Missing or unsafe fixture binary or object")
    check(run("stat", "-f", "-c", "%t", "/sys/fs/bpf") == "cafe4a11", "Mount bpffs first")
    check(run("stat", "-f", "-c", "%t", "/sys/fs/cgroup") == "63677270", "Expected cgroup v2")
    run("systemctl", "is-active", "--quiet", "docker.service")
    sock = Path("/run/docker.sock").lstat()
    check(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 0 and not sock.st_mode & 2,
          "Expected a local rootful Docker socket")
    info = json.loads(docker("info", "--format", "{{json .}}"))
    check(info["Runtimes"]["palladium"]["path"] == ADAPTER and info["DefaultRuntime"] != "palladium"
          and info["CgroupDriver"] == "systemd" and info["CgroupVersion"] == "2"
          and info["Driver"] == "overlay2", "Unexpected Docker setup")
    docker("image", "inspect", IMAGE)
    network, = json.loads(docker("network", "inspect", "pd131"))
    check(network["Driver"] == "bridge" and network["Scope"] == "local"
          and not network["Containers"], "Expected an unused local pd131 bridge")


def save(path, data):
    with path.open("xb") as file:
        file.write(data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":")).encode())
        file.flush()
        os.fsync(file.fileno())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def create(program, *args):
    nonce = secrets.token_hex(16)
    name = f"pd138-{nonce}"
    unit = f"palladium{nonce}.slice"
    run("systemctl", "start", unit)
    subject = docker(
        "create", "--pull=never", "--runtime=palladium", "--network=pd131",
        f"--name={name}", "--ipc=private", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--restart=no", f"--cgroup-parent={unit}", IMAGE, program, *args,
    )
    check(re.fullmatch("[0-9a-f]{64}", subject), "Expected full Docker ID")
    return {"id": subject, "nonce": nonce, "name": name}


def inventory(cases):
    bindings = [{"deployment": case["name"], "container_id": case["id"]} for case in cases]
    return {"version": 1, "instances": [{"id": INSTANCE, "owner_uid": 0, "runtime": "docker",
            "socket": "/run/docker.sock", "bindings": bindings}]}


def verify_record(subject, boot, assignment):
    seal = RESTORE / f"{subject}.json"
    record = json.loads((RESTORE / f"{subject}.attempt").read_bytes())
    intent = record["subject"]
    check(record["version"] == 1 and record["boot_id"] == boot and record["instance"] == INSTANCE
          and intent["container_id"] == subject and intent["generation"] == 1
          and intent == json.loads(seal.read_bytes()) and bytes(record["seal"]).hex() == digest(seal)
          and bytes(intent["assignment"]).hex() == digest(assignment),
          "Attempt differs from approved subject")


def enroll(case, rows):
    subject = case["id"]
    target, = [row["target"] for row in rows if row["display_name"] == case["name"]
               and row["instance"] == INSTANCE and row["reason"] == "container_stopped"]
    assignment = STAGED / f"{subject}.json"
    save(assignment, {"engine": "docker", "instance": INSTANCE, "container_id": subject,
                      "image_id": IMAGE, "target": target, "nonce": list(bytes.fromhex(case["nonce"])),
                      "network": "pd131", "generation": 1, "rule": {"mode": "block", "sites": []}})
    for verb in ("install", "seal-restore", "enroll-restore"):
        run(ADAPTER, verb, subject)
    return assignment


def pinned(case):
    pins = PINS / case["nonce"]
    unit = f"palladium{case['nonce']}.slice"
    group = Path("/sys/fs/cgroup") / unit
    hook, = json.loads(run("bpftool", "-j", "cgroup", "show", str(group)))
    program, = [path for path in pins.iterdir() if re.fullmatch("[0-9a-f]{64}", path.name)]
    info = json.loads(run("bpftool", "-j", "prog", "show", "pinned", str(program)))
    check(hook["attach_type"] == "cgroup_inet_egress" and hook["attach_flags"] == "multi"
          and hook["id"] == info["id"] and info["name"] == "pd_egress",
          "Missing expected parent attachment")
    return group, info["id"]


def verify_running(subject, state, group, program):
    pid = state["Pid"]
    child = group / f"docker-{subject}.scope"
    check(state["Running"] is True and pid > 1, "Missing live Docker init")
    proc = Path(f"/proc/{pid}")
    expected = f"0::/{group.name}/{child.name}\n"
    identity = proc.stat().st_ino, child.stat().st_ino
    check((proc / "cgroup").read_text() == expected, "Unexpected init placement")
    hooks = json.loads(run("bpftool", "-j", "cgroup", "show", str(child), "effective"))
    check([entry["id"] for entry in hooks if entry["attach_type"] == "cgroup_inet_egress"] == [program],
          "Unexpected effective egress on the live init")
    check((proc / "cgroup").read_text() == expected
          and identity == (proc.stat().st_ino, child.stat().st_ino), "Init placement changed")


def supervised_start():
    RESTORE.mkdir(mode=0o700)
    cases = [create("/bin/true"), create("sleep", "180")]
    save(CONFIG, inventory(cases))
    rows = json.loads(run(INVENTORY))["workloads"]
    for case, expected in zip(cases, ("exited", "running"), strict=True):
        subject = case["id"]
        enroll(case, rows)
        group, program = pinned(case)
        check(run(ADAPTER, "supervised-start", subject) == expected, "Unexpected launch outcome")
        record, = json.loads(docker("inspect", "--type=container", subject))
        state = record["State"]
        check(record["Id"] == subject and state["Status"] == expected and not state["Error"]
              and not state["StartedAt"].startswith("0001-"), "Unexpected Docker observation")
        check(pinned(case) == (group, program), "Parent guard changed")
        if expected == "running":
            verify_running(subject, state, group, program)
        else:
            check(state["Running"] is False and state["Pid"] == state["ExitCode"] == 0
                  and not state["FinishedAt"].startswith("0001-"), "Expected a clean exit")
        check(not os.path.lexists(RESTORE / f"{subject}.attempt")
              and not any(os.path.lexists(STAGED / f"{subject}.{phase}")
                          for phase in ("armed", "created", "started")), "Unresolved launch")
        print(f"PASS supervised Docker {expected} with original guard", flush=True)


def prepare(boot):
    RESTORE.mkdir(mode=0o700)
    controlled = create("/bin/true")
    failed = create("/not-an-executable")
    cases = [controlled, failed]
    save(CONFIG, inventory(cases))
    rows = json.loads(run(INVENTORY))["workloads"]
    for case in cases:
        subject = case["id"]
        assignment = enroll(case, rows)
        seal = RESTORE / f"{subject}.json"
        marker = RESTORE / f"{subject}.attempt"
        if case is controlled:
            # Fixture only. Model an interruption before the first Docker request.
            save(marker, {"version": 1, "boot_id": boot, "nonce": list(secrets.token_bytes(32)),
                          "instance": INSTANCE, "subject": json.loads(seal.read_bytes()),
                          "seal": list(bytes.fromhex(digest(seal)))})
        else:
            run(ADAPTER, "supervised-start", subject, refused=True)
            check(docker("inspect", "--format", "{{.State.Error}}", subject),
                  "Docker did not record a failed start")
        verify_record(subject, boot, assignment)
        case["marker"] = digest(marker)
        run(ADAPTER, "docker-recover-guard", boot, subject, refused=True)
        run(ADAPTER, "supervised-start", subject, refused=True)
        check(digest(marker) == case["marker"], "Same-boot refusal changed the marker")
    save(STATE, {"boot": boot, "cases": cases})
    print("PASS controlled interruption and failed Docker start retained both attempts")


def unchanged(case):
    subject = case["id"]
    check(digest(RESTORE / f"{subject}.attempt") == case["marker"], "Attempt changed")
    check(docker("inspect", "--format", "{{.State.Status}} {{.State.Pid}}", subject)
          == "created 0", "Subject did not remain stopped")
    for phase in ("armed", "created", "started"):
        check(not os.path.lexists(STAGED / f"{subject}.{phase}"), "Unexpected launch record")


def after_reboot(boot, state):
    controlled, failed = state["cases"]
    for case in (controlled, failed):
        run(ADAPTER, "stage-restore", case["id"], refused=True)
        check(not os.path.lexists(STAGED / f"{case['id']}.json"), "Unexpected staging")
    check(run(ADAPTER, "attempt-status", failed["id"]).startswith("assignment_unverified "),
          "Unexpected status of failed start")
    subject = controlled["id"]
    nonce = controlled["nonce"]
    unit = f"palladium{nonce}.slice"
    run("systemctl", "start", unit)
    run(ADAPTER, "docker-recover-guard", boot, subject, refused=True)
    save(STAGED / f"{subject}.json", (RESTORE / f"{subject}.assignment").read_bytes())
    run(ADAPTER, "docker-recover-guard", state["boot"], subject, refused=True)
    pins = PINS / nonce
    check(not os.path.lexists(pins), "Refused operation installed pins")
    result = run(ADAPTER, "docker-recover-guard", boot, subject)
    check(result.startswith("guard_installed "), "Missing guard result")
    group, _ = pinned(controlled)
    check("populated 0" in (group / "cgroup.events").read_text().splitlines(),
          "Expected an empty parent")
    run(ADAPTER, "docker-recover-guard", boot, subject, refused=True)
    for verb in ("arm", "supervised-start", "stage-restore"):
        run(ADAPTER, verb, subject, refused=True)
    check(run(ADAPTER, "attempt-status", subject).startswith("quiescence_unproven "),
          "Expected a matching empty guard with an unresolved attempt")
    unchanged(controlled)
    unchanged(failed)
    print("PASS real failed attempt preserved, controlled empty guard recovered, starts inhibited")


def preflight(prepare, boot):
    require_guest(prepare)
    check(str(uuid.UUID(boot, version=4)) == boot, "Invalid kernel boot ID")
    subjects = set(docker("ps", "--all", "--quiet", "--no-trunc").splitlines())
    if prepare:
        check(not subjects, "Expected an unused Docker engine")
        return None
    state = json.loads(STATE.read_bytes())
    cases = state["cases"]
    check(boot != state["boot"] and str(uuid.UUID(state["boot"], version=4)) == state["boot"],
          "Expected a real guest reboot")
    check(len(cases) == len(subjects) == 2 and subjects == {case["id"] for case in cases}
          and len({case["nonce"] for case in cases}) == 2
          and inventory(cases) == json.loads(CONFIG.read_bytes()), "Fixture changed")
    for case in cases:
        check(re.fullmatch("[0-9a-f]{64}", case["id"]) and re.fullmatch("[0-9a-f]{32}", case["nonce"])
              and case["name"] == "pd138-" + case["nonce"], "Invalid fixture state")
        for suffix in ("assignment", "json", "lock", "attempt"):
            private(RESTORE / f"{case['id']}.{suffix}")
        verify_record(case["id"], state["boot"], RESTORE / f"{case['id']}.assignment")
        unchanged(case)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("step", choices=("prepare", "after-reboot", "supervised-start"))
    args = parser.parse_args()
    first = args.step != "after-reboot"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    state = preflight(first, boot)
    if args.step == "supervised-start":
        check(not any((link / "device").exists() for link in Path("/sys/class/net").iterdir())
              and all(not json.loads(run("ip", family, "-j", "route", "show", "default"))
                      for family in ("-4", "-6")), "Use a guest without an adapter or default route")
    os.umask(0o077)
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    if args.step == "supervised-start":
        supervised_start()
    elif first:
        prepare(boot)
    else:
        after_reboot(boot, state)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        raise SystemExit("Docker fixture prerequisites or evidence unavailable") from None
