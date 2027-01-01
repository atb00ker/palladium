"""Exercise Docker supervised start or guard-only recovery in a dedicated, disposable QEMU guest."""

import argparse
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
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
DOCKER_SOCKET = Path("/run/docker.sock")
ENDPOINT_FIELDS = (
    "NetworkID", "EndpointID", "MacAddress", "IPAddress", "IPPrefixLen", "Gateway",
    "GlobalIPv6Address", "GlobalIPv6PrefixLen", "IPv6Gateway", "IPAMConfig",
    "Links", "Aliases", "DNSNames", "DriverOpts",
)
HOST_CONFIG_FIELDS = (
    "AutoRemove", "Binds", "CapAdd", "CapDrop", "CgroupParent", "CgroupnsMode", "ConsoleSize",
    "IpcMode", "MaskedPaths", "Mounts", "NetworkMode", "OomKillDisable", "PidMode", "PortBindings",
    "Privileged", "PublishAllPorts", "ReadonlyPaths", "RestartPolicy", "Runtime", "SecurityOpt", "UTSMode",
)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, refused=False, timeout=180):
    result = subprocess.run(
        args, env=ENV, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False
    )
    check(result.returncode == int(refused), f"Unexpected {Path(args[0]).name} result")
    return result.stdout.strip()


def docker(*args, **kwargs):
    return run("/usr/bin/docker", "--host", "unix:///run/docker.sock", *args, **kwargs)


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


def canonical_hash(value):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def host_config_hashes(config):
    fields = config if isinstance(config, dict) else {}
    missing = ["missing", None]

    def sample(value):
        return ["null" if value is None else "present", canonical_hash(value)]

    hashes = {key: sample(fields[key]) if key in fields else missing for key in HOST_CONFIG_FIELDS}
    remainder = {key: value for key, value in fields.items() if key not in HOST_CONFIG_FIELDS}
    if isinstance(config, dict):
        hashes["other"] = sample(remainder) if remainder else missing
    else:
        hashes["other"] = sample(config)
    return hashes


def host_config_changes(previous, current):
    if previous is None:
        return []
    labels = []
    for key in (*HOST_CONFIG_FIELDS, "other"):
        if key not in previous:
            continue
        before, after = previous[key], current[key]
        if before == after:
            continue
        if after[0] == "missing":
            change = "removed"
        elif after[0] == "null":
            change = "null"
        elif before[0] == "missing":
            change = "added"
        else:
            change = "different"
        labels.append(f"host_config.{key}:{change}")
    return labels


def metadata_unverified(phase, changed):
    print(f"DOCKER_COMPLETION_METADATA_UNVERIFIED {phase} {','.join(changed)}", flush=True)
    raise RuntimeError("Docker completed-record fixture stopped at unverified metadata")


class DockerReadback(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(DOCKER_SOCKET))


def docker_engine_inspect(subject):
    check(re.fullmatch(r"[0-9a-f]{64}", subject) is not None, "Expected exact Docker subject")
    connection = DockerReadback("localhost", timeout=5)
    try:
        # The stopped Docker verifier uses this unversioned Engine endpoint.
        connection.request("GET", f"/containers/{subject}/json")
        with connection.getresponse() as reply:
            check(reply.status == 200, "Docker inspect readback failed")
            limit = 128 * 1024
            contents = reply.read(limit + 1)
            check(0 < len(contents) <= limit, "Invalid Docker inspect length")
            return json.loads(contents)
    finally:
        connection.close()


def metadata_shape(record, case, bridge):
    config = record["HostConfig"]
    endpoint = record["NetworkSettings"]["Networks"]["pd131"]
    oom = config.get("OomKillDisable")
    if type(oom) is bool:
        oom_state = "true" if oom else "false"
    elif oom is None:
        oom_state = "null" if "OomKillDisable" in config else "missing"
    else:
        oom_state = "other"
    network = endpoint.get("NetworkID")
    if network is None:
        network_state = "null" if "NetworkID" in endpoint else "missing"
    elif network == "":
        network_state = "empty"
    else:
        network_state = "matching" if network == bridge else "other"
    names = endpoint.get("DNSNames")
    expected = {case["name"], case["id"][:12]}
    if names is None:
        dns_state = "null" if "DNSNames" in endpoint else "missing"
    elif names == []:
        dns_state = "empty"
    elif isinstance(names, list) and all(isinstance(name, str) and name in expected for name in names):
        dns_state = "subject-only"
    else:
        dns_state = "other"
    return {"oom_kill_disable": oom_state, "network_id": network_state, "dns_names": dns_state}


def observe_completion_metadata(case, phase, count, previous_start=None):
    expected = "created" if previous_start is None else "exited"
    subject = case["id"]
    identity = DOCKER_SOCKET.stat()
    network, = json.loads(docker("network", "inspect", "pd131"))
    check(re.fullmatch(r"[0-9a-f]{64}", network["Id"]) is not None, "Expected exact Docker bridge")
    for index in range(count):
        cli, = json.loads(docker("inspect", "--type=container", subject))
        engine = docker_engine_inspect(subject)
        check(
            all(record["Id"] == subject and record["Name"] == "/" + case["name"]
                and record["State"]["Pid"] == 0 and record["State"]["Status"] == expected
                for record in (cli, engine))
            and cli["Created"] == engine["Created"]
            and os.path.samestat(identity, DOCKER_SOCKET.stat()),
            "Docker metadata diagnostic lost the stopped subject or engine",
        )
        if previous_start is not None:
            verify_clean_exit(cli["State"], previous_start)
            verify_clean_exit(engine["State"], previous_start)
        print("DOCKER_COMPLETION_METADATA_SHAPE", phase, index + 1,
              json.dumps({"cli": metadata_shape(cli, case, network["Id"]),
                          "engine": metadata_shape(engine, case, network["Id"])}, sort_keys=True),
              flush=True)


def stopped_evidence(case, seal, previous, phase):
    subject = case["id"]
    before = DOCKER_SOCKET.stat()
    record, = json.loads(docker("inspect", "--type=container", subject))
    state = record["State"]
    check(record["Id"] == subject and record["Name"] == f"/{case['name']}"
          and record["Image"].removeprefix("sha256:") == IMAGE
          and state["Status"] in ("created", "exited") and state["Pid"] == 0
          and all(state[key] is False for key in ("Running", "Restarting", "Paused", "Dead")),
          "Expected the original stopped Docker subject")
    engine = json.loads(docker("info", "--format", "{{json .}}"))
    network, = json.loads(docker("network", "inspect", "pd131"))
    networks = record["NetworkSettings"]["Networks"]
    if set(networks) != {"pd131"} or not isinstance(networks["pd131"], dict):
        metadata_unverified(phase, ["container.endpoint"])
    endpoint = networks["pd131"]
    host_config = record["HostConfig"]
    if seal.get("version") == 2:
        short_id = subject[:12]
        hostname = record["Config"]["Hostname"]
        names = list(dict.fromkeys(name for name in (case["name"], short_id, hostname) if name))
        status = state["Status"]
        measured_created = (status == "created" and host_config.get("OomKillDisable") is False
                            and endpoint.get("NetworkID") == "" and endpoint.get("DNSNames") is None)
        measured_exited = (status == "exited" and host_config.get("OomKillDisable") is None
                           and endpoint.get("NetworkID") == network["Id"] and endpoint.get("DNSNames") == names)
        if not (
            engine["ServerVersion"] == "26.1.5+dfsg1" and engine["CgroupVersion"] == "2"
            and engine["OomKillDisable"] is False
            and hostname in ("", case["name"], short_id)
            and endpoint.get("Aliases") in (None, [])
            and "OomKillDisable" in host_config and "DNSNames" in endpoint
            and (measured_created or measured_exited)
        ):
            metadata_unverified(phase, ["versioned_metadata"])
        host_config = host_config | {"OomKillDisable": False}
        endpoint = endpoint | {"NetworkID": network["Id"], "DNSNames": names}
    # Mirror the sealed fields exactly. Store only digests for comparison and
    # report labels from this fixed set, never raw values or dynamic field names.
    approval = {
        "container": {"name": record["Name"], "created": record["Created"], "config": record["Config"],
                      "host_config": host_config, "endpoint": endpoint},
        "engine": {"id": engine["ID"], "version": engine["ServerVersion"], "data_root": engine["DockerRootDir"],
                   "storage_driver": engine["Driver"], "cgroup_driver": engine["CgroupDriver"],
                   "cgroup_version": engine["CgroupVersion"], "runtime": engine["Runtimes"]["palladium"]},
        "network": {name: value for name, value in network.items() if name != "Containers"},
    }
    recorded = {f"{kind}.{key}": canonical_hash(value)
                for kind in ("container", "engine") for key, value in approval[kind].items()}
    recorded["network.IPAM"] = canonical_hash(network["IPAM"])
    recorded["network.other"] = canonical_hash({key: value for key, value in approval["network"].items()
                                                 if key != "IPAM"})
    recorded.update({f"endpoint.{key}": canonical_hash([key in endpoint, endpoint.get(key)])
                     for key in ENDPOINT_FIELDS})
    recorded["endpoint.other"] = canonical_hash({key: value for key, value in endpoint.items()
                                                 if key not in ENDPOINT_FIELDS})
    host_hashes = host_config_hashes(host_config)
    previous_aggregate = (None if previous is None else
                          {key: value for key, value in previous.items() if key != "host_config_fields"})
    if canonical_hash(approval) != bytes(seal["metadata"]).hex() or (
        previous_aggregate is not None and recorded != previous_aggregate
    ):
        changed = sorted(key for key in recorded if previous_aggregate is not None
                         and recorded[key] != previous_aggregate.get(key))
        if "container.host_config" in changed:
            changed.extend(host_config_changes(previous.get("host_config_fields"), host_hashes))
        metadata_unverified(phase, changed or ["sealed_projection"])
    if endpoint.get("NetworkID") not in (None, "", network["Id"]):
        metadata_unverified(phase, ["endpoint.NetworkID"])
    run(INVENTORY, "--verify-rootful-stopped-binding", "docker", INSTANCE, seal["target"]["id"], subject)
    check(os.path.samestat(before, DOCKER_SOCKET.stat()), "Docker socket changed during observation")
    recorded["host_config_fields"] = host_hashes
    return state, recorded


def protected_approvals(case):
    subject = case["id"]
    paths = (CONFIG, *(RESTORE / f"{subject}.{suffix}" for suffix in ("assignment", "json", "lock")))
    result = {}
    for path in paths:
        private(path)
        entry = path.stat()
        result[path.suffix if path != CONFIG else "inventory"] = [entry.st_dev, entry.st_ino, digest(path)]
    return result


def completed_evidence(case, approval, launch_boot, request, after):
    subject = case["id"]
    marker = RESTORE / f"{subject}.attempt"
    private(marker)
    record = json.loads(marker.read_bytes())
    attempt = record["attempt"]
    seal = json.loads((RESTORE / f"{subject}.json").read_bytes())
    completed = record["completed"]
    approved = hashlib.sha256()
    for suffix in (".json", ".assignment"):
        device, inode, sha = approval[suffix]
        approved.update(device.to_bytes(8, sys.byteorder))
        approved.update(inode.to_bytes(8, sys.byteorder))
        approved.update(bytes.fromhex(sha))
    check(record["version"] == 2 and record["request"] == {"id": request, "after": after}
          and attempt["version"] == 1 and attempt["boot_id"] == launch_boot and attempt["instance"] == INSTANCE
          and attempt["subject"] == seal and bytes(attempt["seal"]).hex() == approval[".json"][2]
          and seal["container_id"] == subject and bytes(seal["assignment"]).hex() == approval[".assignment"][2]
          and completed["outcome"] == "exited" and len(bytes(completed["receipt"])) == 32
          and any(completed["receipt"]) and bytes(completed["approval"]) == approved.digest(),
          "Unexpected Docker completion evidence")
    check(protected_approvals(case) == approval, "Protected approvals changed")
    token = digest(marker)
    check(run(ADAPTER, "attempt-status", subject).startswith(f"completion_observed exited {token} "),
          "Missing exact completion observation")
    check(not any(os.path.lexists(STAGED / f"{subject}.{phase}") for phase in ("armed", "created", "started")),
          "Unexpected boot-local launch record")
    return [marker.stat().st_dev, marker.stat().st_ino, token]


def empty_block_guard(case):
    group, program_id = pinned(case)
    check("populated 0" in (group / "cgroup.events").read_text().splitlines()
          and "nr_descendants 0" in (group / "cgroup.stat").read_text().splitlines(),
          "Expected the empty bound parent")
    prefixes = PINS / case["nonce"] / "prefixes"
    info = json.loads(run("bpftool", "-j", "map", "show", "pinned", str(prefixes)))
    program = json.loads(run("bpftool", "-j", "prog", "show", "id", str(program_id)))
    rows = json.loads(run("bpftool", "-j", "map", "dump", "pinned", str(prefixes)))
    expected = {(8).to_bytes(4, sys.byteorder) + bytes([family]) + bytes(19) for family in (4, 6)}
    actual = [bytes(int(item, 16) for item in row["key"]) for row in rows]
    check(program["id"] == program_id and type(info["id"]) is int and info["id"] > 0
          and info["id"] in program["map_ids"] and info["type"] == "lpm_trie"
          and info["frozen"] == 1 and len(rows) == 2
          and set(actual) == expected and all(row["value"] == ["0x00"] for row in rows),
          "Expected the original frozen IPv4/IPv6 Block policy")
    return group.stat().st_ino, program_id


def verify_clean_exit(state, previous):
    check(state["Status"] == "exited" and state["ExitCode"] == 0 and not state["Error"]
          and state["StartedAt"] != previous and not state["StartedAt"].startswith("0001-")
          and not state["FinishedAt"].startswith("0001-"), "Expected the exact clean Docker exit")


def completed_prepare(boot):
    RESTORE.mkdir(mode=0o700)
    case = create("/bin/true")
    subject = case["id"]
    save(CONFIG, inventory([case]))
    enroll(case, json.loads(run(INVENTORY))["workloads"], stable_metadata=True)
    approval = protected_approvals(case)
    seal = json.loads((RESTORE / f"{subject}.json").read_bytes())
    before, profile = stopped_evidence(case, seal, None, "before-first-start")
    observe_completion_metadata(case, "before-first-start", 1)
    guard = empty_block_guard(case)
    request = secrets.token_hex(32)
    check(run(ADAPTER, "supervised-start", request, "initial", subject) == "exited",
          "Expected exact supervised clean exit")
    marker = completed_evidence(case, approval, boot, request, None)
    check(empty_block_guard(case) == guard, "Initial guard identity changed")
    observe_completion_metadata(case, "after-first-exit", 2, before["StartedAt"])
    after, _ = stopped_evidence(case, seal, profile, "after-first-exit")
    verify_clean_exit(after, before["StartedAt"])
    save(STATE, {"mode": "completed", "boot": boot, "case": case, "approval": approval, "marker": marker,
                 "request": request, "started": after["StartedAt"], "profile": profile})
    print("PASS Docker completion and stopped approval matched before reboot", flush=True)


def completed_after_reboot(boot):
    require_guest(False)
    saved = json.loads(STATE.read_bytes())
    previous_boot = saved["boot"]
    check(saved["mode"] == "completed" and boot != previous_boot
          and str(uuid.UUID(previous_boot, version=4)) == previous_boot, "Expected a distinct completed-record boot")
    case = saved["case"]
    subject, nonce = case["id"], case["nonce"]
    check(re.fullmatch("[0-9a-f]{64}", subject) and re.fullmatch("[0-9a-f]{32}", nonce)
          and case["name"] == f"pd138-{nonce}", "Unexpected completed fixture identity")
    check(docker("ps", "--all", "--quiet", "--no-trunc") == subject
          and json.loads(CONFIG.read_bytes()) == inventory([case]), "Completed Docker store changed")
    approval = saved["approval"]
    check(protected_approvals(case) == approval, "Original enrollment or seal identity changed")
    seal = json.loads((RESTORE / f"{subject}.json").read_bytes())
    state, _ = stopped_evidence(case, seal, saved["profile"], "after-reboot")
    check(state["StartedAt"] == saved["started"] and state["Status"] == "exited", "Original stopped start changed")
    request = saved["request"]
    marker = completed_evidence(case, approval, previous_boot, request, None)
    check(marker == saved["marker"] and not os.path.lexists(STAGED / f"{subject}.json")
          and not os.path.lexists(PINS / nonce), "Expected original completion and no boot-local state")
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    run("systemctl", "start", f"palladium{nonce}.slice")
    run(ADAPTER, "stage-restore", subject)
    assignment = STAGED / f"{subject}.json"
    private(assignment)
    check(assignment.read_bytes() == (RESTORE / f"{subject}.assignment").read_bytes(), "Staging changed approval bytes")
    stopped_evidence(case, seal, saved["profile"], "before-ordinary-restore")
    run(ADAPTER, "restore-guard", subject)
    guard = empty_block_guard(case)
    token = marker[2]
    check(run(ADAPTER, "supervised-start", request, "initial", subject) == "replayed exited",
          "Expected exact historical replay")
    run(ADAPTER, "supervised-start", request, token, subject, refused=True)
    successor = secrets.token_hex(32)
    check(successor != request, "Request ID was reused")
    run(ADAPTER, "supervised-start", successor, "initial", subject, refused=True)
    current, _ = stopped_evidence(case, seal, saved["profile"], "before-successor")
    check(current["StartedAt"] == saved["started"] and completed_evidence(
        case, approval, previous_boot, request, None
    ) == marker and empty_block_guard(case) == guard, "A rejected request or replay changed the original workload")
    check(run(ADAPTER, "supervised-start", successor, token, subject) == "exited",
          "Expected the deliberate successor to exit cleanly")
    finished, _ = stopped_evidence(case, seal, saved["profile"], "after-successor-exit")
    verify_clean_exit(finished, saved["started"])
    next_marker = completed_evidence(case, approval, boot, successor, token)
    check(next_marker[2] != token, "Successor did not record a distinct completion")
    run(ADAPTER, "supervised-start", request, "initial", subject, refused=True)
    run(ADAPTER, "supervised-start", secrets.token_hex(32), token, subject, refused=True)
    final, _ = stopped_evidence(case, seal, saved["profile"], "after-delayed-requests")
    check(final["StartedAt"] == finished["StartedAt"] and completed_evidence(
        case, approval, boot, successor, token
    ) == next_marker and empty_block_guard(case) == guard, "Delayed requests changed the successor")
    check(docker("rm", subject) == subject, "Expected operator removal of the exact stopped workload")
    run(ADAPTER, "retire", subject)
    check(not os.path.lexists(PINS / nonce) and completed_evidence(
        case, approval, boot, successor, token
    ) == next_marker, "Retirement changed completion evidence or retained pins")
    print("PASS completed Docker record restored, exact successor exited, stale requests refused and guard retired",
          flush=True)


def create(program, *args, address=None, address6=None):
    nonce = secrets.token_hex(16)
    name = f"pd138-{nonce}"
    unit = f"palladium{nonce}.slice"
    run("systemctl", "start", unit)
    network = tuple(f"--{flag}={value}" for flag, value in (("ip", address), ("ip6", address6)) if value is not None)
    subject = docker(
        "create", "--pull=never", "--runtime=palladium", "--network=pd131",
        *network, f"--name={name}", "--ipc=private", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--restart=no", f"--cgroup-parent={unit}", IMAGE, program, *args,
    )
    check(re.fullmatch("[0-9a-f]{64}", subject), "Expected full Docker ID")
    return {"id": subject, "nonce": nonce, "name": name}


def inventory(cases):
    bindings = [{"deployment": case["name"], "container_id": case["id"]} for case in cases]
    return {"version": 1, "instances": [{"id": INSTANCE, "owner_uid": 0, "runtime": "docker",
            "socket": "/run/docker.sock", "bindings": bindings}]}


def verify_record(subject, boot, assignment, request=None):
    seal = RESTORE / f"{subject}.json"
    record = json.loads((RESTORE / f"{subject}.attempt").read_bytes())
    if request is not None:
        check(record["version"] == 2 and record["request"] == {"id": request, "after": None}
              and record["completed"] is None, "Expected a new unresolved Docker request")
        record = record["attempt"]
    intent = record["subject"]
    check(record["version"] == 1 and record["boot_id"] == boot and record["instance"] == INSTANCE
          and intent["container_id"] == subject and intent["generation"] == 1
          and intent == json.loads(seal.read_bytes()) and bytes(record["seal"]).hex() == digest(seal)
          and bytes(intent["assignment"]).hex() == digest(assignment),
          "Attempt differs from approved subject")


def enroll(case, rows, *, stable_metadata=False, rule=None):
    subject = case["id"]
    target, = [row["target"] for row in rows if row["display_name"] == case["name"]
               and row["instance"] == INSTANCE and row["reason"] == "container_stopped"]
    assignment = STAGED / f"{subject}.json"
    save(assignment, {"engine": "docker", "instance": INSTANCE, "container_id": subject,
                      "image_id": IMAGE, "target": target, "nonce": list(bytes.fromhex(case["nonce"])),
                      "network": "pd131", "generation": 1,
                      "rule": {"mode": "block", "sites": []} if rule is None else rule})
    seal = "seal-docker-26-restore" if stable_metadata else "seal-restore"
    for verb in ("install", seal, "enroll-restore"):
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
        request = secrets.token_hex(32)
        run(ADAPTER, "supervised-start", subject, refused=True)
        check(run(ADAPTER, "supervised-start", request, "initial", subject) == expected, "Unexpected launch outcome")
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
        marker = RESTORE / f"{subject}.attempt"
        token = digest(marker)
        check(run(ADAPTER, "attempt-status", subject).startswith(f"completion_observed {expected} {token} "),
              "Missing exact completion observation")
        check(run(ADAPTER, "supervised-start", request, "initial", subject) == f"replayed {expected}",
              "Exact replay did not report the historical result")
        run(ADAPTER, "supervised-start", request, token, subject, refused=True)
        run(ADAPTER, "supervised-start", secrets.token_hex(32), "initial", subject, refused=True)
        replayed, = json.loads(docker("inspect", "--type=container", subject))
        check(all(replayed["State"][key] == state[key] for key in ("StartedAt", "Pid")),
              "Replay or rejected request changed the original start")
        check(digest(marker) == token and not any(os.path.lexists(STAGED / f"{subject}.{phase}")
                          for phase in ("armed", "created", "started")), "Unresolved launch")
        if expected == "exited":
            check(docker("rm", subject) == subject, "Expected the exact stopped workload to be removed")
            run(ADAPTER, "retire", subject)
            check(not os.path.lexists(PINS / case["nonce"]) and digest(marker) == token,
                  "Retirement changed the durable completion or left guard pins")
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
        request = None
        if case is controlled:
            # Fixture only. Model an interruption before the first Docker request.
            save(marker, {"version": 1, "boot_id": boot, "nonce": list(secrets.token_bytes(32)),
                          "instance": INSTANCE, "subject": json.loads(seal.read_bytes()),
                          "seal": list(bytes.fromhex(digest(seal)))})
        else:
            request = secrets.token_hex(32)
            case["request"] = request
            run(ADAPTER, "supervised-start", request, "initial", subject, refused=True)
            check(docker("inspect", "--format", "{{.State.Error}}", subject),
                  "Docker did not record a failed start")
        verify_record(subject, boot, assignment, request)
        case["marker"] = digest(marker)
        run(ADAPTER, "docker-recover-guard", boot, subject, refused=True)
        run(ADAPTER, "supervised-start", secrets.token_hex(32), "initial", subject, refused=True)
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
    for verb in ("arm", "stage-restore"):
        run(ADAPTER, verb, subject, refused=True)
    run(ADAPTER, "supervised-start", secrets.token_hex(32), "initial", subject, refused=True)
    run(ADAPTER, "docker-recover-guard", boot, failed["id"], refused=True)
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
        verify_record(case["id"], state["boot"], RESTORE / f"{case['id']}.assignment", case.get("request"))
        unchanged(case)
    return state


def require_offline():
    check(not any((link / "device").exists() for link in Path("/sys/class/net").iterdir())
          and all(not json.loads(run("ip", family, "-j", "route", "show", "default"))
                  for family in ("-4", "-6")), "Use a guest without an adapter or default route")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("step", choices=("prepare", "after-reboot", "supervised-start",
                                         "completed-prepare", "completed-after-reboot"))
    args = parser.parse_args()
    first = args.step != "after-reboot"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if args.step == "completed-after-reboot":
        check(str(uuid.UUID(boot, version=4)) == boot, "Invalid kernel boot ID")
        require_offline()
        os.umask(0o077)
        completed_after_reboot(boot)
        return
    state = preflight(first, boot)
    if args.step in ("supervised-start", "completed-prepare"):
        require_offline()
    os.umask(0o077)
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    if args.step == "supervised-start":
        supervised_start()
    elif args.step == "completed-prepare":
        completed_prepare(boot)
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
