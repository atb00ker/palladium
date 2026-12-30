"""Check helper-only package replacement, rules restore and removal offline."""

import argparse
import copy
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
from contextlib import contextmanager
from pathlib import Path

HELPER = "palladium-helper"
FIREWALL = "palladium-firewalld.service"
WEB = "palladium-firewall-web.service"
CONTROL = "palladium_package_control"
CONTROL_ADDRESS = ("127.0.0.1", 24818)
CONTROL_SERVER = r"""
import os
import socket
import sys

with socket.create_server(("127.0.0.1", int(sys.argv[1]))) as listener:
    address = os.environ["NOTIFY_SOCKET"]
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.sendto(b"READY=1", address)
    while True:
        stream, _ = listener.accept()
        with stream, stream.makefile("rb") as reader:
            while line := reader.readline(64):
                stream.sendall(line)
"""


def run(*arguments, input=None, check=True, umask=-1):
    return subprocess.run(
        arguments, input=input, text=True, capture_output=True, check=check, timeout=60,
        umask=umask,
    )


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def api(operation, **fields):
    message = json.dumps({"version": 2, "op": operation, **fields})
    reply = json.loads(run("palladium-firewalld", "api", input=message).stdout)
    require(reply["ok"], f"The local service refused {operation}")
    return reply["result"]


def restore_rules(backup):
    revision = api("rules")["rules_revision"]
    api("validate_replace", expected_revision=revision, backup=backup)
    session = api("open_session")["session"]
    try:
        outcome = api("replace", expected_revision=revision, backup=backup, session=session)
        if pending := outcome.get("pending"):
            api("confirm", pending_revision=pending["revision"], session=session)
    finally:
        api("close_session", session=session)
    require(api("export") == backup, "The exported rules differ after restore")


def enforcing():
    status = api("status")
    require(status["on"] and status["enforcing"], "The local firewall is not enforcing")


def invocation():
    identifier = run("systemctl", "show", "--property=InvocationID", "--value", FIREWALL).stdout.strip()
    require(len(identifier) == 32 and identifier != "0" * 32, "The firewall has no service invocation")
    return identifier


def web_listener():
    return run("ss", "-H", "-ltn", "sport = :24817").stdout.splitlines()


def tables():
    result = json.loads(run("nft", "-a", "-j", "list", "tables").stdout)
    return {
        (table["family"], table["name"]): table["handle"]
        for item in result["nftables"]
        if (table := item.get("table")) is not None
    }


def application_identity(unit):
    result = run("systemctl", "show", "--property=ActiveState,MainPID,InvocationID", unit)
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
    pid, invocation_id = int(fields["MainPID"]), fields["InvocationID"]
    require(fields["ActiveState"] == "active" and pid > 1
            and re.fullmatch(r"[0-9a-f]{32}", invocation_id) and invocation_id != "0" * 32,
            "The unrelated application service is not active")
    return pid, invocation_id


@contextmanager
def unrelated_application():
    unit = f"package-control-{secrets.token_hex(8)}.service"
    run("systemd-run", "--quiet", "--collect", f"--unit={unit}", "--uid=nobody",
        "--property=Type=notify", "--property=TimeoutStartSec=10", "--property=TimeoutStopSec=5",
        "--property=RuntimeMaxSec=15min", "--property=Restart=no", "--",
        "/usr/bin/python3", "-I", "-c", CONTROL_SERVER, str(CONTROL_ADDRESS[1]))
    try:
        original = application_identity(unit)
        with (socket.create_connection(CONTROL_ADDRESS, timeout=3) as stream,
              stream.makefile("rb") as reader):
            def verify():
                require(application_identity(unit) == original,
                        "The unrelated application service changed identity")
                token = secrets.token_hex(16).encode("ascii") + b"\n"
                stream.sendall(token)
                require(reader.readline(64) == token,
                        "The unrelated application's original connection failed")

            verify()
            yield verify
    finally:
        stopped = run("systemctl", "stop", unit, check=False)
        if stopped.returncode:
            load = run("systemctl", "show", "--property=LoadState", "--value", unit, check=False)
            require(load.stdout.strip() == "not-found", "Could not stop the unrelated application")


def exercise(old, replacement, rpm, private_umask, verify_application):
    install = ("rpm", "-U", "--replacepkgs") if rpm else ("dpkg", "-i")
    remove = ("rpm", "-e") if rpm else ("dpkg", "-r")
    run(*install, old)
    require(run("systemctl", "is-active", "--quiet", FIREWALL, WEB, check=False).returncode != 0,
            "A fresh helper install started a service")
    require(not web_listener(), "A fresh helper install opened the Web listener")
    verify_application()
    run("palladium-firewalld", "enable")
    enforcing()

    original = api("export")
    require(not original["policy"]["apps"] and not original["containers"],
            "Expected an empty policy in the disposable guest")
    seeded = copy.deepcopy(original)
    seeded["policy"]["apps"] = [{"app": "fixture-browser", "mode": "limit", "sites": ["example.test"]}]
    restore_rules(seeded)
    backup = api("export")
    print("PASS rules-only backup from a confirmed application rule", flush=True)

    previous_invocation = invocation()
    run(*install, replacement)
    enforcing()
    require(invocation() != previous_invocation, "Package replacement did not restart the active firewall")
    require(not web_listener() and api("export") == backup,
            "Package replacement changed the confirmed rules or Web state")
    verify_application()
    restore_rules(original)
    restore_rules(backup)
    print("PASS helper replacement restarted the active firewall, retained rules and allowed CLI restore", flush=True)

    run("palladium-firewall-web", "enable", umask=0o077 if private_umask else -1)
    enforcing()
    require([line.split()[3] for line in web_listener()] == ["127.0.0.1:24817"],
            "Expected one loopback Web listener before removal")
    run("nft", "create", "table", "inet", CONTROL)
    try:
        before = tables()
        require(("inet", "palladium") in before, "The installed firewall did not create its table")
        verify_application()
        run(*remove, HELPER)
        require(run("systemctl", "is-active", "--quiet", FIREWALL, WEB, check=False).returncode != 0,
                "A service is still active after helper removal")
        require(not Path("/run/palladium/firewall.sock").exists() and not web_listener(),
                "Helper removal left a listener")
        after = tables()
        require(("inet", "palladium") not in after
                and after.get(("inet", CONTROL)) == before[("inet", CONTROL)],
                "Helper removal did not preserve the unrelated table and release its own table")
        verify_application()
    finally:
        run("nft", "delete", "table", "inet", CONTROL)
    if rpm:
        require(run("getenforce").stdout.strip() == "Enforcing", "SELinux enforcement changed")
    print("PASS helper removal stopped both services and released only its own firewall table", flush=True)
    print("PASS the unrelated application kept its service identity and original TCP connection", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--private-umask", action="store_true",
                        help="Enable Web access under umask 077")
    parser.add_argument("old", type=Path)
    parser.add_argument("replacement", type=Path)
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() == 0, "Use a root shell in the disposable guest")
    require(run("systemd-detect-virt", "--vm").stdout.strip() == "qemu"
            and os.listdir("/sys/class/net") == ["lo"],
            "Use a disposable QEMU guest with only loopback")
    old, replacement = args.old.resolve(strict=True), args.replacement.resolve(strict=True)
    require(old.suffix == replacement.suffix and old.suffix in (".deb", ".rpm"),
            "Supply a pair of Debian or RPM packages")
    rpm = old.suffix == ".rpm"
    if rpm:
        require(run("getenforce").stdout.strip() == "Enforcing", "Run the RPM case with SELinux enforcing")
    query = ("rpm", "-q", "--quiet") if rpm else ("dpkg-query", "-W", "-f=${db:Status-Status}")
    for package in (HELPER, "palladium"):
        status = run(*query, package, check=False)
        require(status.returncode == 1 and not status.stdout,
                f"The guest already has a package record for {package}")
    metadata = []
    digests = set()
    for archive in (old, replacement):
        if rpm:
            fields = run("rpm", "-qp", "--qf", "%{NAME}\n%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n%{ARCH}", archive)
            name, *identity = fields.stdout.splitlines()
        else:
            name = run("dpkg-deb", "-f", archive, "Package").stdout.strip()
            identity = run("dpkg-deb", "-f", archive, "Version", "Architecture").stdout.splitlines()
        require(name == HELPER and len(identity) == 2, "Both archives must be helper-only packages")
        metadata.append(identity)
        with archive.open("rb") as package:
            digests.add(hashlib.file_digest(package, "sha256").hexdigest())
    require(len(digests) == 2 and metadata[0] == metadata[1],
            "Use distinct helper builds with the same version and architecture")
    with unrelated_application() as verify_application:
        exercise(old, replacement, rpm, args.private_umask, verify_application)


if __name__ == "__main__":
    main()
