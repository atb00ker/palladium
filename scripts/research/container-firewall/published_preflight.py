"""Check stopped rootful port bindings in a fresh, offline QEMU guest."""

import argparse
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

import docker_guard_recovery as docker
import podman_supervised_start as podman
from docker_guard_recovery import (
    ADAPTER, CONFIG, ENV, INVENTORY, PINS, RESTORE, STAGED, check, digest, run, save,
)
from measure import IMAGE

INSTANCE = "proof-publication"
REFUSAL = "Palladium: Published ports are unsupported. Omit --publish and --publish-all.\n"
CASES = {
    "explicit": ("--publish=127.0.0.1:39101:8080/tcp",),
    "wildcard": ("--publish=39102:8080/udp",),
    "dynamic": ("--publish=8080/tcp",),
    "publish-all": ("--publish-all", "--expose=8080/tcp"),
    "expose-only": ("--expose=8080/tcp",),
    "no-bind": (),
}


def require_guest(engine):
    if engine == "podman":
        podman.require_guest()
    else:
        docker.require_guest(True)
        check(not docker.docker("ps", "--all", "--quiet"), "Expected an unused Docker engine")
        version = docker.docker("version", "--format", "{{.Server.Version}}")
        check(version.startswith("26."), "Expected Docker 26")
        for device in Path("/sys/class/net").iterdir():
            check(device.name == "lo" or ((device / "bridge").is_dir()
                  and not any((device / "brif").iterdir())), "Only loopback and empty bridges allowed")


def create(engine, network, flags):
    nonce = secrets.token_hex(16)
    name = f"pd138-{nonce}"
    parent = f"palladium{nonce}.slice"
    run("systemctl", "start", parent)
    cli = docker.docker if engine == "docker" else podman.podman
    runtime = ["--runtime=palladium"] if engine == "docker" else [f"--runtime={ADAPTER}", "--cgroups=no-conmon"]
    subject = cli(
        "create", "--pull=never", *runtime, f"--network={network}", f"--name={name}",
        "--ipc=private", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--restart=no",
        f"--cgroup-parent={parent}", *flags, IMAGE, "/bin/true",
    )
    check(re.fullmatch("[0-9a-f]{64}", subject), "Expected full ID")
    return {"id": subject, "nonce": nonce, "name": name}


def inspect(engine, subject):
    args = ("inspect", "--type=container", subject)
    if engine == "docker":
        views = [docker.docker(*args)]
    else:
        views = [podman.podman(*args), run("/usr/bin/podman", "--remote", "--url",
                 f"unix://{podman.SOCKET}", *args)]
    for view in views:
        record, = json.loads(view)
        state = record["State"]
        check(record["Id"] == subject and not state["Running"] and state["Pid"] == 0
              and state["Status"] == "created", "Expected an unstarted subject")
        host = record["HostConfig"]
        exposed = record["Config"].get("ExposedPorts") or {}
        yield host["PortBindings"], host["PublishAllPorts"], "8080/tcp" in exposed


def expectation(engine, label, bindings, publish_all, exposed):
    check(publish_all is (label == "publish-all"), "Unexpected automatic publication flag")
    if label == "publish-all" and engine == "docker":
        check(bindings == {} and exposed, "Expected deferred Docker publication")
        return REFUSAL
    if label in ("expose-only", "no-bind"):
        check(bindings == {} and exposed == (label == "expose-only"), "Unexpected unbound control")
        return None
    key = "8080/udp" if label == "wildcard" else "8080/tcp"
    check(set(bindings) == {key}, "Unexpected publication protocol or port")
    binding, = bindings[key]
    host, port = binding["HostIp"], binding["HostPort"]
    if label == "explicit":
        check(host == "127.0.0.1" and port == "39101", "Unexpected explicit binding")
    else:
        check(host == ("" if engine == "docker" else "0.0.0.0"), "Expected wildcard host")
        if label == "wildcard":
            check(port == "39102", "Unexpected wildcard port")
        elif engine == "docker":
            check(port == "", "Expected dynamic port")
        else:
            check(1 <= int(port) <= 65535, "Expected an allocated port")
    return REFUSAL


def prepare(engine, cases):
    for directory in (STAGED, PINS):
        directory.mkdir(mode=0o700, exist_ok=True)
    RESTORE.mkdir(mode=0o700)
    if engine == "podman":
        podman.ANCHOR.mkdir(mode=0o700)
        save(podman.ANCHOR / "store-id", secrets.token_bytes(32))
    bindings = [{"deployment": case["name"], "container_id": case["id"]} for case in cases.values()]
    socket = "/run/docker.sock" if engine == "docker" else str(podman.SOCKET)
    save(CONFIG, {"version": 1, "instances": [{"id": INSTANCE, "owner_uid": 0, "runtime": engine,
          "socket": socket, "bindings": bindings}]})
    return json.loads(run(INVENTORY))["workloads"]


def records():
    return {path: (path.stat().st_ino, digest(path)) for directory in (STAGED, RESTORE)
            for path in directory.iterdir()}


def adapter(verb, subject, expected):
    before = records()
    result = subprocess.run(
        [ADAPTER, verb, subject], env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, timeout=90,
    )
    check(records() == before, "Adapter changed assignments or created a phase or attempt")
    if expected:
        check(result.returncode == 1 and not result.stdout and result.stderr == expected,
              "Missing exact refusal or unexpected output")
    else:
        check(result.returncode == 0 and not result.stderr, "Unpublished control failed")
        if verb == "podman-snapshot":
            check(json.loads(result.stdout)["version"] == 1, "Missing snapshot")
        else:
            check(not result.stdout, "Unexpected install output")


def unguarded(group, nonce):
    result = subprocess.run(
        ["bpftool", "-j", "cgroup", "show", str(group)], env=ENV, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=30,
    )
    check(result.returncode == 0 and not result.stderr, "Unable to inspect parent attachments")
    # Debian bpftool can return a blank line for a successful empty query.
    hooks = [] if not result.stdout.strip() else json.loads(result.stdout)
    return hooks == [] and not os.path.lexists(PINS / nonce)


def exercise(engine, network, label, case, rows):
    subject, nonce = case["id"], case["nonce"]
    parent = f"palladium{nonce}.slice"
    group = podman.CGROUP / parent
    target, = [row["target"] for row in rows if row["instance"] == INSTANCE
               and row["display_name"] == case["name"] and row["reason"] == "container_stopped"]
    assignment = {"engine": engine, "container_id": subject, "image_id": IMAGE,
                  "target": target, "nonce": list(bytes.fromhex(nonce)), "network": network,
                  "generation": 1, "rule": {"mode": "block", "sites": []}}
    save(STAGED / f"{subject}.json", assignment)
    views = list(inspect(engine, subject))
    check(all(view == views[0] for view in views), "Local and socket port views differ")
    expected = expectation(engine, label, *views[0])
    check(unguarded(group, nonce), "Parent already guarded")
    adapter("install", subject, expected)
    if engine == "podman":
        save(RESTORE / f"{subject}.assignment", {**assignment, "instance": INSTANCE})
        save(RESTORE / f"{subject}.lock", b"")
        adapter("podman-snapshot", subject, expected)
    if expected:
        check(unguarded(group, nonce), "Refusal left a pin or attachment")
    else:
        podman.pinned(parent, nonce)
    check("populated 0" in (group / "cgroup.events").read_text().splitlines()
          and list(inspect(engine, subject)) == views, "Subject or publication changed")
    print("PASS", engine, label, "refused" if expected else "guard installed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("engine", choices=("docker", "podman"))
    engine = parser.parse_args().engine
    require_guest(engine)
    os.umask(0o077)
    network = "pd131"
    if engine == "podman":
        network = f"pd138-{secrets.token_hex(6)}"
        podman.podman("network", "create", "--driver=bridge", "--ipv6", network)
    cases = {label: create(engine, network, flags) for label, flags in CASES.items()}
    rows = prepare(engine, cases)
    for label, case in cases.items():
        exercise(engine, network, label, case, rows)


if __name__ == "__main__":
    main()
