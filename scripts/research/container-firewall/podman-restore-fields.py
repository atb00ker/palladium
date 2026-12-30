"""Measure stopped rootful Podman metadata across API restart and a guest reboot."""

import argparse
import hashlib
import json
import os
import secrets
import stat
import subprocess
import tempfile
from pathlib import Path

from measure import IMAGE

STATE = Path("/root/pd138-podman-fields")
BOOT = Path("/proc/sys/kernel/random/boot_id")
SOCKET = Path("/run/podman/podman.sock")
RUNTIME = "/usr/lib/palladium/palladium-rootful"
HOST_ENV = {"HOME": "/root", "PATH": "/usr/sbin:/usr/bin"}


def command(*args):
    return subprocess.run(
        args, capture_output=True, check=False, text=True, timeout=30, env=HOST_ENV
    )


def run(*args):
    completed = command(*args)
    if completed.returncode != 0:
        # Inspection and daemon errors may include container configuration.
        raise RuntimeError(f"{Path(args[0]).name} fixture operation failed")
    return completed.stdout.strip()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def remote(*args):
    return json.loads(run("podman", "--remote", "--url", f"unix://{SOCKET}", *args))


def one(value):
    check(
        isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict),
        "Expected exactly one inspect record",
    )
    return value[0]


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def fields(container, info, network, name):
    host = info.get("host", {})
    store = info.get("store", {})
    config = container.get("HostConfig", {})
    endpoint = container.get("NetworkSettings", {}).get("Networks", {}).get(name)
    return {
        "container.Id": container.get("Id"),
        "container.Image": container.get("Image"),
        "container.Name": container.get("Name"),
        "container.Created": container.get("Created"),
        "container.Config": container.get("Config"),
        "container.HostConfig": config,
        "container.HostConfig.CgroupParent": config.get("CgroupParent"),
        "container.HostConfig.NetworkMode": config.get("NetworkMode"),
        "container.OCIRuntime": container.get("OCIRuntime"),
        "container.State.Status": container.get("State", {}).get("Status"),
        "container.NetworkSettings.endpoint": endpoint,
        "container.NetworkSettings.endpoint.NetworkID": (endpoint or {}).get(
            "NetworkID"
        ),
        "info.version": info.get("version"),
        "info.host.id": host.get("id"),
        "info.host.cgroupManager": host.get("cgroupManager"),
        "info.host.cgroupVersion": host.get("cgroupVersion"),
        "info.host.ociRuntime": host.get("ociRuntime"),
        "info.host.networkBackend": host.get("networkBackend"),
        "info.host.networkBackendInfo": host.get("networkBackendInfo"),
        "info.store.graphRoot": store.get("graphRoot"),
        "info.store.graphDriverName": store.get("graphDriverName"),
        "network.id": network.get("id"),
        "network.driver": network.get("driver"),
        "network.network_interface": network.get("network_interface"),
        "network.config": {
            key: value for key, value in network.items() if key.lower() != "containers"
        },
    }


def snapshot(state):
    container = one(remote("inspect", "--type=container", state["container"]))
    network = one(remote("network", "inspect", state["network"]))
    info = remote("info", "--format=json")
    readiness = container.get("State", {})
    check(
        container.get("Id") == state["container"]
        and container.get("Name") in (state["name"], f"/{state['name']}")
        and container.get("Image") in (IMAGE, f"sha256:{IMAGE}")
        and readiness.get("Running") is False
        and readiness.get("Pid") == 0,
        "Expected the exact stopped fixture container",
    )
    check(network.get("driver") == "bridge", "Expected a Podman bridge")
    socket = SOCKET.stat()
    values = fields(container, info, network, state["network"])
    values["api.socket_identity"] = [socket.st_dev, socket.st_ino]
    boot = BOOT.read_text().strip()
    invocation = run(
        "systemctl", "show", "podman.service", "-p", "InvocationID", "--value"
    )
    check(
        bool(boot and invocation and invocation.strip("0")),
        "Expected boot and API service identities",
    )
    return {
        "boot": boot,
        "invocation": invocation,
        "fields": {
            key: None if value is None else digest(value)
            for key, value in values.items()
        },
    }


def compare(label, baseline, current):
    print(label)
    print("boot unchanged:", baseline["boot"] == current["boot"])
    print(
        "API service invocation unchanged:",
        baseline["invocation"] == current["invocation"],
    )
    for key, value in sorted(current["fields"].items()):
        previous = baseline["fields"][key]
        verdict = (
            "absent"
            if previous is None and value is None
            else ("unchanged" if previous == value else "changed")
        )
        print(f"{key}: {verdict}")


def save(state):
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as pending:
        json.dump(state, pending)
    Path(pending.name).replace(STATE / "state.json")


def validate_directory():
    mode = STATE.lstat()
    check(
        mode.st_uid == 0
        and stat.S_ISDIR(mode.st_mode)
        and stat.S_IMODE(mode.st_mode) == 0o700,
        "Expected fixture-owned state directory",
    )


def create(state):
    container = run(
        "podman",
        "create",
        "--pull=never",
        f"--name={state['name']}",
        f"--network={state['network']}",
        f"--cgroup-parent={state['slice']}",
        f"--runtime={RUNTIME}",
        "--cgroups=no-conmon",
        "--ipc=private",
        "--restart=no",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        IMAGE,
        "/bin/true",
    )
    check(
        len(container) == 64 and all(char in "0123456789abcdef" for char in container),
        "Expected a full fixture container ID",
    )
    return container


def network_record(state):
    return one(remote("network", "inspect", state["network"]))


def prepare():
    check(
        Path(RUNTIME).is_file() and os.access(RUNTIME, os.X_OK),
        "Install the experimental adapter first",
    )
    run("podman", "image", "exists", IMAGE)
    STATE.mkdir(mode=0o700)
    nonce = secrets.token_hex(16)
    state = {
        "name": f"pd138-fields-{nonce}",
        "network": f"pd138-fields-{nonce}",
        "slice": f"palladium{nonce}.slice",
        "container": None,
        "network_id": None,
    }
    save(state)
    run("systemctl", "start", state["slice"])
    run(
        "podman",
        "network",
        "create",
        "--driver=bridge",
        "--ipv6",
        state["network"],
    )
    state["network_id"] = network_record(state)["id"]
    save(state)
    state["container"] = create(state)
    save(state)
    state["baseline"] = snapshot(state)
    save(state)
    print("Recorded stopped container, bridge and API baseline")


def restart(state):
    before = snapshot(state)
    check(
        before["boot"] == state["baseline"]["boot"],
        "Run the API restart check before rebooting",
    )
    run("systemctl", "restart", "podman.service")
    after = snapshot(state)
    check(
        before["boot"] == after["boot"] and before["invocation"] != after["invocation"],
        "Expected a different API service invocation in the same boot",
    )
    compare("API restart", before, after)
    state["restarted"] = True
    save(state)


def after_reboot(state):
    check(state.get("restarted"), "Record the API restart before rebooting")
    check(not state.get("replaced"), "The replacement trial already ran")
    check(
        BOOT.read_text().strip() != state["baseline"]["boot"],
        "Expected a real guest reboot",
    )
    after = snapshot(state)
    compare("Guest reboot", state["baseline"], after)
    check(
        network_record(state)["id"] == state["network_id"],
        "Bridge identity changed before replacement",
    )
    run("systemctl", "start", state["slice"])
    run("podman", "rm", state["container"])
    original = state["container"]
    state["container"] = create(state)
    state["replaced"] = True
    save(state)
    replacement = snapshot(state)
    check(
        original != state["container"]
        and after["fields"]["container.Name"]
        == replacement["fields"]["container.Name"],
        "Expected the same name with a distinct container ID",
    )
    compare("Same-name replacement", after, replacement)


def cleanup(state):
    if not state["network_id"]:
        result = command("podman", "network", "exists", state["network"])
        check(
            result.returncode == 1,
            "Cleanup incomplete. The bridge identity was never recorded.",
        )
    container = state["container"]
    if container:
        result = command("podman", "container", "exists", container)
        check(result.returncode in (0, 1), "Could not check the fixture container")
        if result.returncode == 0:
            run("podman", "rm", container)
    if state["network_id"]:
        check(
            network_record(state)["id"] == state["network_id"],
            "Refuse to remove a changed bridge",
        )
        run("podman", "network", "rm", state["network"])
    run("systemctl", "stop", state["slice"])
    (STATE / "state.json").unlink()
    STATE.rmdir()
    print("Removed fixture container, bridge, slice and state")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument(
        "step", choices=("prepare", "restart", "after-reboot", "cleanup")
    )
    args = parser.parse_args()
    check(
        os.geteuid() == 0 and run("systemd-detect-virt", "--vm") == "qemu",
        "Use the prepared disposable QEMU guest as root",
    )
    socket = SOCKET.lstat()
    check(
        stat.S_ISSOCK(socket.st_mode) and socket.st_uid == 0,
        "Start the rootful podman.socket",
    )
    if args.step == "prepare":
        prepare()
        return
    validate_directory()
    state = json.loads((STATE / "state.json").read_text())
    {"restart": restart, "after-reboot": after_reboot, "cleanup": cleanup}[args.step](
        state
    )


if __name__ == "__main__":
    try:
        main()
    except (
        RuntimeError,
        ValueError,
        OSError,
        KeyError,
        subprocess.TimeoutExpired,
    ) as error:
        # Exception payloads from parsers or filesystem operations are not fixture output.
        raise SystemExit(
            str(error)
            if type(error) is RuntimeError
            else "Podman fixture operation failed"
        ) from None
