"""Check helper-only package replacement, rules restore and removal offline."""

import argparse
import copy
import hashlib
import json
import os
import subprocess
from pathlib import Path

HELPER = "palladium-helper"
FIREWALL = "palladium-firewalld.service"
WEB = "palladium-firewall-web.service"
CONTROL = "palladium_package_control"


def run(*arguments, input=None, check=True):
    return subprocess.run(
        arguments, input=input, text=True, capture_output=True, check=check, timeout=60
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


def web_listener():
    return run("ss", "-H", "-ltn", "sport = :24817").stdout.splitlines()


def tables():
    result = json.loads(run("nft", "-a", "-j", "list", "tables").stdout)
    return {
        (table["family"], table["name"]): table["handle"]
        for item in result["nftables"]
        if (table := item.get("table")) is not None
    }


def exercise(old, replacement):
    run("dpkg", "-i", old)
    require(run("systemctl", "is-active", "--quiet", FIREWALL, WEB, check=False).returncode != 0,
            "A fresh helper install started a service")
    require(not web_listener(), "A fresh helper install opened the Web listener")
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

    run("dpkg", "-i", replacement)
    run("systemctl", "restart", FIREWALL)
    enforcing()
    require(not web_listener() and api("export") == backup,
            "Package replacement changed the confirmed rules or Web state")
    restore_rules(original)
    restore_rules(backup)
    print("PASS helper replacement retained rules and CLI restored the backup", flush=True)

    run("palladium-firewall-web", "enable")
    enforcing()
    require([line.split()[3] for line in web_listener()] == ["127.0.0.1:24817"],
            "Expected one loopback Web listener before removal")
    run("nft", "create", "table", "inet", CONTROL)
    try:
        before = tables()
        require(("inet", "palladium") in before, "The installed firewall did not create its table")
        run("dpkg", "-r", HELPER)
        require(run("systemctl", "is-active", "--quiet", FIREWALL, WEB, check=False).returncode != 0,
                "A service is still active after helper removal")
        require(not Path("/run/palladium/firewall.sock").exists() and not web_listener(),
                "Helper removal left a listener")
        after = tables()
        require(("inet", "palladium") not in after
                and after.get(("inet", CONTROL)) == before[("inet", CONTROL)],
                "Helper removal did not preserve the unrelated table and release its own table")
    finally:
        run("nft", "delete", "table", "inet", CONTROL)
    print("PASS helper removal stopped both services and released only its own firewall table", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("old", type=Path)
    parser.add_argument("replacement", type=Path)
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() == 0, "Use a root shell in the disposable guest")
    require(run("systemd-detect-virt", "--vm").stdout.strip() == "qemu"
            and os.listdir("/sys/class/net") == ["lo"],
            "Use a disposable QEMU guest with only loopback")
    for package in (HELPER, "palladium"):
        status = run("dpkg-query", "-W", "-f=${db:Status-Status}", package, check=False)
        require(status.returncode == 1 and not status.stdout,
                f"The guest already has a package record for {package}")
    old, replacement = args.old.resolve(strict=True), args.replacement.resolve(strict=True)
    metadata = []
    digests = set()
    for archive in (old, replacement):
        require(run("dpkg-deb", "-f", archive, "Package").stdout.strip() == HELPER,
                "Both archives must be helper-only Debian packages")
        metadata.append(run("dpkg-deb", "-f", archive, "Version", "Architecture").stdout)
        with archive.open("rb") as package:
            digests.add(hashlib.file_digest(package, "sha256").hexdigest())
    require(len(digests) == 2 and metadata[0] == metadata[1],
            "Use distinct helper builds with the same version and architecture")
    exercise(old, replacement)


if __name__ == "__main__":
    main()
