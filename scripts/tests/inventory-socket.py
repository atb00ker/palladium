"""Check the installed inventory boundary in a disposable systemd Linux guest."""

import json
import os
import pwd
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

FEED = Path("/run/palladium-inventory.sock")
UNIT = "palladium-inventory.socket"
DAEMON = "palladium-firewalld.service"


def api(operation):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(4)
        stream.connect("/run/palladium/firewall.sock")
        stream.sendall(json.dumps({"version": 2, "op": operation}).encode() + b"\n")
        reply = json.load(stream.makefile())
        assert reply["ok"]
        return reply["result"]


def wait(action, ready):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        reply = action()
        if ready(reply):
            return reply
        time.sleep(0.25)
    raise AssertionError("The installed inventory did not reach the expected state")


def verify(owner, name):
    assert os.geteuid() == 0
    uid = pwd.getpwnam(owner).pw_uid
    assert uid != 0
    file = FEED.stat()
    assert stat.S_ISSOCK(file.st_mode) and file.st_uid == 0
    assert stat.S_IMODE(file.st_mode) == 0o600
    blocked = subprocess.run(
        [
            "runuser",
            "-u",
            owner,
            "--",
            "python3",
            "-c",
            "import socket; s = socket.socket(socket.AF_UNIX); s.connect('/run/palladium-inventory.sock')",
        ],
        capture_output=True,
        check=False,
    )
    assert blocked.returncode != 0 and b"PermissionError" in blocked.stderr

    def rows():
        return {
            row["runtime"]: row
            for row in api("workloads")["workloads"]
            if row["display_name"] == name and row["owner_uid"] == uid
        }

    def live(entries):
        return set(entries) == {"docker", "podman"} and all(
            row["incarnation"] and row["reason"] == "first_packet_unverified"
            for row in entries.values()
        )

    previous = wait(rows, live)
    assert previous["docker"]["target"] != previous["podman"]["target"]
    for row in previous.values():
        assert not {"socket", "container_id", "environment"} & row.keys()
    pid = subprocess.check_output(
        ["systemctl", "show", DAEMON, "-p", "MainPID", "--value"], text=True
    ).strip()
    assert int(pid) > 1
    hidden = subprocess.run(
        [
            "nsenter",
            "--target",
            pid,
            "--mount",
            "--",
            "test",
            "-S",
            f"/run/user/{uid}/docker.sock",
        ],
        check=False,
    )
    assert hidden.returncode == 1
    print(
        "PASS root-only installed feed reports both rootless engines from a separate sandbox"
    )

    initial = api("status")
    subprocess.run(["systemctl", "stop", UNIT], check=True)
    try:
        wait(rows, lambda entries: not entries)
        current = api("status")
        assert current["rules_revision"] == initial["rules_revision"]
        assert current["on"] == initial["on"]
    finally:
        subprocess.run(["systemctl", "start", UNIT], check=True)

    restored = wait(rows, live)
    for runtime, row in restored.items():
        assert row["target"] == previous[runtime]["target"]
        assert row["incarnation"] != previous[runtime]["incarnation"]
    print(
        "PASS losing the feed invalidates live references and reconnect builds a fresh snapshot"
    )


if __name__ == "__main__":
    verify(*sys.argv[1:])
