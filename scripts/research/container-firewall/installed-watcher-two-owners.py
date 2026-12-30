"""Exercise the installed Podman inventory pause in a disposable offline guest."""

import argparse
import fcntl
import importlib
import json
import os
import pwd
import re
import stat
import time
from pathlib import Path

import podman_supervised_start as public

owners = importlib.import_module("rootless-owners")
require = owners.check
NAME = "pd137-watch-pause"
SELECTED = "pd137-pause-a"
CONTROL = "verifier"
CONFIG = Path("/etc/palladium/firewall-inventory.json")
DOMAIN = Path("/run/palladium-watch-pause")
DROPIN = Path("/run/systemd/system/palladium-inventory@.service.d")
FIXTURE = Path("/usr/lib/palladium/palladium-inventory-pause-fixture")
IMAGE = owners.IMAGE


def preflight():
    require(os.getuid() == os.geteuid() == 0 and owners.run("systemd-detect-virt", "--vm") == "qemu",
            "Use a root shell in the disposable guest")
    require(os.listdir("/sys/class/net") == ["lo"]
            and not owners.run("ip", "-4", "route", "show", "default")
            and not owners.run("ip", "-6", "route", "show", "default"), "Expected only loopback")
    require(not any(os.path.lexists(path) for path in (
        CONFIG, DOMAIN, DROPIN, Path("/etc/systemd/system") / DROPIN.name,
        public.FIREWALL_SOCKET, Path("/run/palladium-inventory.sock"),
    )), "Expected a fresh guest without inventory configuration, overrides or active sockets")
    for unit in ("palladium-firewalld.service", "palladium-inventory.socket"):
        properties = owners.run("systemctl", "show", unit, "--property=LoadState,ActiveState")
        state = dict(line.split("=", 1) for line in properties.splitlines())
        require(state == {"LoadState": "loaded", "ActiveState": "inactive"},
                f"Expected installed {unit} to be inactive")
    binary = FIXTURE.lstat()
    require(stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and stat.S_IMODE(binary.st_mode) == 0o755,
            "Expected the exact staged fixture executable")


def wait(description, fn, seconds=48):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        observation = fn()
        if observation:
            return observation
        time.sleep(0.35)
    raise RuntimeError(description)


def accounts():
    other = pwd.getpwnam(CONTROL)
    require(other.pw_uid > 0, "Expected an ordinary control owner")
    try:
        pwd.getpwnam(SELECTED)
    except KeyError:
        pass
    else:
        raise RuntimeError("The selected owner already exists")
    owners.run("useradd", "-m", "-s", "/bin/sh", SELECTED)
    selected = pwd.getpwnam(SELECTED)
    require(selected.pw_uid != other.pw_uid and min(selected.pw_uid, other.pw_uid) > 0,
            "Expected two separate ordinary owners")
    owners.assert_isolated_mappings(selected, other)
    for account in (selected, other):
        owners.run("loginctl", "enable-linger", account.pw_name)
        owners.run("systemctl", "start", f"user@{account.pw_uid}.service")
        owners.check_user_manager(account)
        owners.unit_account(account, "start", "podman.socket")
    owners.assert_isolated_owners(selected, other, "podman")
    owners.load_image(other, selected)
    return selected, other


def subject(account):
    owners.require_unused_name(account, "podman", NAME)
    reply = owners.podman(account, "run", "--detach", "--network=none", "--pull=never",
                          "--name", NAME, IMAGE, "/bin/sleep", "600", timeout=65)
    require(re.fullmatch("[0-9a-f]{64}", reply) is not None, "Expected a full fixture container ID")
    return reply


def service(account):
    data = owners.unit_account(
        account, "show", "podman.service", "--property=ActiveState,InvocationID,ExecMainStartTimestampMonotonic"
    )
    return dict(line.split("=", 1) for line in data.splitlines())


def private_file(path, data):
    with open(path, "xb") as writer:
        writer.write(data)


def marker(path, data):
    temporary = path.with_suffix(".new")
    private_file(temporary, data)
    os.replace(temporary, path)


def rows(pid):
    entries = public.public_read(pid, "workloads")["workloads"]
    result = {}
    for entry in entries:
        if entry.get("instance") in ("pause-a", "pause-b") and entry["coverage"] in ("unsupported", "offline"):
            if entry["display_name"] not in (NAME, NAME + "-renamed", "proof-a", "proof-b"):
                continue
            require(entry["instance"] not in result, "The selected fixture workload is ambiguous")
            result[entry["instance"]] = entry
    return result


def live(row, owner, name):
    return bool(row and row["owner_uid"] == owner.pw_uid and row["display_name"] == name
                and row["runtime"] == "podman" and row["coverage"] == "unsupported"
                and row["reason"] == "first_packet_unverified" and row["incarnation"])


def socket_identity(account):
    entry = owners.runtime_socket(account).lstat()
    require(stat.S_ISSOCK(entry.st_mode) and entry.st_uid == account.pw_uid, "Expected the owner's activation socket")
    return entry.st_dev, entry.st_ino


def test(selected, other, pid):
    def initial():
        state = rows(pid)
        if live(state.get("pause-a"), selected, NAME) and live(state.get("pause-b"), other, NAME):
            return state
        return None

    before = wait("The initial two-owner observation did not become ready", initial)
    a, b = before["pause-a"], before["pause-b"]
    lock = DOMAIN / f"{selected.pw_uid}.lock"
    generation = DOMAIN / f"{selected.pw_uid}.generation"
    socket = socket_identity(selected)

    def held(name):
        state = rows(pid)
        inactive = state.get("pause-a")
        controls = state.get("pause-b")
        if not (inactive and live(controls, other, name)):
            return None
        if (inactive["runtime"], inactive["coverage"], inactive["reason"], inactive["incarnation"]) != (
            "podman", "offline", "runtime_offline", None,
        ):
            return None
        require(inactive["target"] == a["target"] and inactive["owner_uid"] == selected.pw_uid
                and controls["target"] == b["target"] and controls["incarnation"] == b["incarnation"],
                "The pause changed the target or the unrelated owner's live reference")
        return state

    with lock.open("rb") as pause:
        def acquire():
            try:
                fcntl.flock(pause, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                return False

        wait("The selected reader did not release its shared lock", acquire, 30)
        try:
            wait("The selected owner did not appear offline", lambda: held(NAME))
            stopped = wait("The selected Podman service did not become inactive",
                           lambda: (view if (view := service(selected))["ActiveState"] == "inactive" else None), 36)
            require(socket_identity(selected) == socket, "The activation socket changed")
            owners.podman(other, "rename", NAME, NAME + "-renamed")
            wait("The second owner's rename did not refresh during the pause",
                 lambda: held(NAME + "-renamed"), 55)
            require(service(selected) == stopped, "The installed reader activated the paused Podman service")
            marker(generation, b"2\n")
            before_lock, after_lock = os.fstat(pause.fileno()), lock.lstat()
            require((before_lock.st_dev, before_lock.st_ino) == (after_lock.st_dev, after_lock.st_ino),
                    "Generation update changed the selected lock inode")
            owners.podman(selected, "--remote", "--url", "unix://" + str(owners.runtime_socket(selected)),
                          "ps", "--all", "--quiet")
            wait("An independent Podman read did not activate its own service",
                 lambda: service(selected)["ActiveState"] == "active", 8)
            require(held(NAME + "-renamed") and socket_identity(selected) == socket,
                    "An independent read changed the selected watcher report or activation socket")
        finally:
            fcntl.flock(pause, fcntl.LOCK_UN)

    def resumed():
        state = rows(pid)
        one, two = state.get("pause-a"), state.get("pause-b")
        if live(one, selected, NAME) and live(two, other, NAME + "-renamed"):
            require(one["target"] == a["target"] and one["incarnation"] != a["incarnation"]
                    and two["target"] == b["target"] and two["incarnation"] == b["incarnation"],
                    "Resume resurrected a stale selected incarnation or changed the other owner")
            return state
        return None

    wait("The selected watcher did not resume with a fresh view", resumed, 55)
    require(public.daemon_pid() == pid, "The installed firewall daemon restarted")
    print("PASS installed inventory paused one Podman owner, preserved the second owner and refreshed on release",
          flush=True)
    print("PASS independent same-owner Podman read still used its activation socket", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.parse_args()
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    preflight()
    os.umask(0o077)
    selected, other = accounts()
    first, second = subject(selected), subject(other)
    instances = []
    for name, account, subject_id, deployment in [
        ("pause-a", selected, first, "proof-a"), ("pause-b", other, second, "proof-b")
    ]:
        instances.append({"id": name, "runtime": "podman", "owner_uid": account.pw_uid,
                          "socket": str(owners.runtime_socket(account)),
                          "bindings": [{"deployment": deployment, "container_id": subject_id}]})
    private_file(CONFIG, json.dumps({"version": 1, "instances": instances}).encode())
    DOMAIN.mkdir(mode=0o700)
    private_file(DOMAIN / f"{selected.pw_uid}.lock", b"")
    private_file(DOMAIN / f"{selected.pw_uid}.generation", b"1\n")
    DROPIN.mkdir(mode=0o700)
    command = f"[Service]\nExecStart=\nExecStart={FIXTURE} --stream-pause-fixture {selected.pw_uid}\n"
    private_file(DROPIN / "fixture.conf", command.encode())
    owners.run("systemctl", "daemon-reload")
    owners.run("systemctl", "start", "palladium-firewalld.service")
    test(selected, other, public.daemon_pid())

if __name__ == "__main__":
    main()
