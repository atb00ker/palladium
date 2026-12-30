"""Verify installed firewall recovery from an unconfirmed application trial."""

import argparse
import copy
import hashlib
import importlib
import json
import os
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path

package = importlib.import_module("firewall-headless-package")
api, require, run = package.api, package.require, package.run

RULES = Path("/var/lib/palladium/firewall/rules.json")
BACKUP = RULES.with_suffix(".good")
SOCKET = Path("/run/palladium/firewall.sock")
WEB_GATE = Path("/var/lib/palladium-web/gate/enabled")
APP = "fixture-browser"
CONFIRMED_SITE = "192.0.2.31"
TRIAL_SITE = "192.0.2.32"


def stock_unit(unit, rpm_guest):
    unit_path = Path("/usr/lib/systemd/system") / unit
    fragment = Path(run("systemctl", "show", "--property=FragmentPath", "--value", unit).stdout.strip())
    drop_ins = run("systemctl", "show", "--property=DropInPaths", "--value", unit).stdout.split()
    require(fragment.samefile(unit_path), f"Unexpected installed unit fragment for {unit}")
    if not drop_ins:
        return

    vendor = Path("/usr/lib/systemd/system/service.d/10-timeout-abort.conf")
    require(rpm_guest and drop_ins == [str(vendor)],
            f"Unexpected systemd drop-ins for {unit}: {drop_ins}")
    attributes = vendor.lstat()
    require(vendor.is_file() and not vendor.is_symlink() and attributes.st_uid == 0
            and not attributes.st_mode & 0o022,
            "The Fedora systemd drop-in is not protected")
    owner = run("rpm", "-qf", "--qf", "%{NAME}", vendor).stdout
    files = run("rpm", "-qf", "--qf", "[%{FILENAMES}\t%{FILEDIGESTS}\n]", vendor).stdout.splitlines()
    with vendor.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    require(owner.strip() == "systemd" and f"{vendor}\t{digest}" in files,
            "The Fedora systemd drop-in differs from its vendor package")


def install_helper(archive, expected_digest):
    require(os.getuid() == os.geteuid() == 0
            and run("systemd-detect-virt", "--vm").stdout.strip() == "qemu"
            and os.listdir("/sys/class/net") == ["lo"], "Use a root shell in a disposable no-NIC QEMU guest")
    require(not any(os.path.lexists(path) for path in (RULES, BACKUP, SOCKET, WEB_GATE)),
            "Expected a fresh guest without saved rules, firewall socket or Web activation")
    archive = archive.resolve(strict=True)
    require(archive.suffix in (".deb", ".rpm"), "Supply an official helper-only DEB or RPM")
    with archive.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected_digest,
                "Helper package did not match the official artifact checksum")
    if archive.suffix == ".rpm":
        require(run("getenforce").stdout.strip() == "Enforcing", "Use a Fedora guest with SELinux enforcing")
        query = ("rpm", "-q", "--quiet")
        name = run("rpm", "-qp", "--qf", "%{NAME}", archive).stdout.strip()
        install = ("rpm", "-U")
    else:
        query = ("dpkg-query", "-W", "-f=${db:Status-Status}")
        name = run("dpkg-deb", "-f", archive, "Package").stdout.strip()
        install = ("dpkg", "-i")
    require(name == package.HELPER, "Expected the helper-only package")
    for installed in (package.HELPER, "palladium"):
        status = run(*query, installed, check=False)
        require(status.returncode == 1 and not status.stdout, "The guest already has a Palladium package record")
    run(*install, archive)
    for unit in (package.FIREWALL, package.WEB):
        stock_unit(unit, rpm_guest=archive.suffix == ".rpm")
    require(run("systemctl", "is-active", "--quiet", package.FIREWALL, check=False).returncode != 0,
            "A fresh helper install started the firewall")


def require_web_off():
    properties = run("systemctl", "show", "--all", "--property=ActiveState,ExecMainStartTimestampMonotonic", package.WEB)
    state = dict(line.split("=", 1) for line in properties.stdout.splitlines())
    require(state == {"ActiveState": "inactive", "ExecMainStartTimestampMonotonic": "0"}
            and not os.path.lexists(WEB_GATE) and not package.web_listener(),
            "The Web service started or acquired an activation marker or listener")


def installed_rules(site, version):
    output = run("nft", "-n", "list", "chain", "inet", "palladium", "output").stdout
    app = run("nft", "-n", "list", "chain", "inet", "palladium", "app0").stdout
    prefix_set = run("nft", "-n", "list", "set", "inet", "palladium", "app0_net4").stdout
    require(('oifname "lo" accept' in {line.strip() for line in output.splitlines()}) == (version == 1)
            and "ip daddr @app0_net4 accept" in {line.strip() for line in app.splitlines()}
            and re.search(r"\belements\s*=\s*\{\s*" + re.escape(site) + r"(?:/32)?\s*\}", prefix_set),
            "The installed kernel rules did not match the application policy and network scope")


def rejected_confirm(session, revision, code):
    request = {"version": 2, "op": "confirm", "session": session, "pending_revision": revision}
    answer = run("palladium-firewalld", "api", input=json.dumps(request), check=False)
    reply = json.loads(answer.stdout)
    require(answer.returncode != 0 and reply["ok"] is False and reply["error"]["code"] == code,
            "The restarted daemon did not reject the old confirmation as expected")


def remaining(deadline):
    seconds = deadline - time.monotonic()
    require(seconds > 0, "Recovery did not complete before the original trial deadline")
    return seconds


def exercise():
    require_web_off()
    run("palladium-firewalld", "enable")
    package.enforcing()
    baseline = api("export")
    require(baseline["policy"].get("version", 1) == 1
            and not baseline["policy"]["apps"] and not baseline["containers"],
            "Expected unused V1 firewall State")
    baseline["policy"]["apps"] = [{"app": APP, "mode": "limit", "sites": [CONFIRMED_SITE]}]
    package.restore_rules(baseline)
    confirmed_files = RULES.read_bytes(), BACKUP.read_bytes()
    require(confirmed_files[0] == confirmed_files[1], "Confirmed rules and good copy differ")
    installed_rules(CONFIRMED_SITE, 1)
    before = api("capabilities")
    revision = before["revisions"]["rules_revision"]
    old_invocation = package.invocation()
    trial = copy.deepcopy(baseline)
    trial["policy"]["version"] = 2
    trial["policy"]["apps"][0]["sites"] = [TRIAL_SITE]
    api("validate_replace", expected_revision=revision, backup=trial)
    session = api("open_session")["session"]
    started = time.monotonic()
    result = api("replace", expected_revision=revision, backup=trial, session=session)
    pending = result["pending"]
    published_deadline = datetime.fromisoformat(pending["deadline"])
    require(published_deadline.tzinfo is not None, "The trial deadline needs an explicit timezone")
    deadline = min(started + 60, time.monotonic() + (published_deadline.timestamp() - time.time()))
    status = api("status")
    rows = api("rules")["rules"]
    rule, = rows
    require(status["on"] and status["enforcing"] and status["policy_version"] == 2
            and status["saved_policy_version"] == 1 and status["rules_revision"] == revision
            and status["pending"] == {**pending, "confirmable": True} and pending["effective"] is True
            and rule["target"] == {"kind": "application", "id": APP} and rule["pending"] is True
            and rule["sites"] == [CONFIRMED_SITE] and rule["effective_sites"] == [TRIAL_SITE]
            and api("export") == baseline and (RULES.read_bytes(), BACKUP.read_bytes()) == confirmed_files,
            "The expected live application trial was not in effect with the confirmed files retained")
    installed_rules(TRIAL_SITE, 2)
    require(package.invocation() == old_invocation, "The daemon restarted before the controlled restart")
    require_web_off()
    print("PASS live application trial changed the kernel rules and retained the confirmed files", flush=True)

    subprocess.run(["systemctl", "restart", package.FIREWALL], check=True, timeout=remaining(deadline))
    after = api("capabilities")
    status = api("status")
    require(package.invocation() != old_invocation and after["cache"]["generation"] != before["cache"]["generation"]
            and after["device"] == before["device"] and status["rules_revision"] != revision
            and status["on"] and status["enforcing"] and status["policy_version"] == status["saved_policy_version"] == 1
            and "pending" not in status and "reason" not in status and api("export") == baseline
            and (RULES.read_bytes(), BACKUP.read_bytes()) == confirmed_files,
            "Restart did not restore the original confirmed policy under a new daemon epoch")
    installed_rules(CONFIRMED_SITE, 1)
    remaining(deadline)
    rejected_confirm(session, pending["revision"], "permission_denied")
    fresh_session = api("open_session")["session"]
    require(fresh_session != session, "Restart reused the old session token")
    rejected_confirm(fresh_session, pending["revision"], "confirmation_expired")
    api("close_session", session=fresh_session)
    final = api("status")
    policy_fields = ("on", "enforcing", "policy_version", "saved_policy_version", "status_revision", "rules_revision")
    require(all(final[key] == status[key] for key in policy_fields) and "pending" not in final and "reason" not in final
            and api("export") == baseline
            and (RULES.read_bytes(), BACKUP.read_bytes()) == confirmed_files,
            "Attempting the old confirmation changed the recovered policy")
    require_web_off()
    remaining(deadline)
    print("PASS new daemon restored the confirmed policy and kernel rules before the original deadline", flush=True)
    print("PASS old confirmations were refused and Web stayed off", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--sha256", required=True, help="Helper digest from the official artifact manifest")
    parser.add_argument("helper", type=Path)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{64}", args.sha256), "Supply the lowercase SHA256 from the official manifest")
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    os.environ.pop("PALLADIUM_FIREWALL_SOCKET", None)
    install_helper(args.helper, args.sha256)
    exercise()


if __name__ == "__main__":
    main()
