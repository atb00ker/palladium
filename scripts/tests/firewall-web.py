"""Exercise the installed web service in a disposable headless Linux guest."""

import argparse
import hashlib
import http.cookiejar
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener
from uuid import UUID

ORIGIN = "http://127.0.0.1:24817"
SOCKET = Path("/run/palladium/firewall.sock")
MARKER = Path("/var/lib/palladium-web/gate/enabled")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
WEB_UNIT = "palladium-firewall-web.service"
BASE = "/api/v1/"


def run_web(*arguments):
    return subprocess.check_output(
        ["/usr/bin/palladium-firewall-web", *arguments],
        text=True,
    )


class Browser:
    def __init__(self, origin=ORIGIN, prefix="", context=None):
        self.origin = origin
        self.prefix = prefix
        self.opener = build_opener(
            HTTPCookieProcessor(http.cookiejar.CookieJar()),
            HTTPSHandler(context=context),
        )
        self.csrf = ""

    def call(self, endpoint, payload=None, *, status=200, origin=None, csrf=None):
        headers = {}
        if payload is not None:
            headers = {
                "Origin": origin or self.origin,
                "Content-Type": "application/json",
                "X-Palladium-CSRF": self.csrf if csrf is None else csrf,
            }
        request = Request(
            self.origin + self.prefix + BASE + endpoint,
            data=None if payload is None else json.dumps(payload).encode(),
            headers=headers,
        )
        try:
            response = self.opener.open(request, timeout=15)
        except HTTPError as error:
            response = error
        with response:
            assert response.status == status, (endpoint, response.status)
            assert response.headers["Cache-Control"] == "no-store"
            return json.load(response)

    def login(self, secret):
        response = self.call("auth/login", {"token": secret}, csrf="login")
        self.csrf = response["csrf"]
        return response["role"]


def local(operation, **fields):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(4)
        stream.connect(str(SOCKET))
        stream.sendall(
            json.dumps({"version": 2, "op": operation, **fields}).encode() + b"\n"
        )
        return json.load(stream.makefile())


def no_listener():
    try:
        with socket.create_connection(("127.0.0.1", 24817), timeout=0.25):
            return False
    except OSError:
        return True


def wait(predicate):
    for _ in range(60):
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("The installed service did not reach the expected state")


def enforcing_backup_digest():
    cli = "/usr/bin/palladium-firewalld"
    status = json.loads(subprocess.check_output([cli, "status", "--json"], timeout=15))
    assert (
        status["on"] is True
        and status["enforcing"] is True
        and status.get("pending") is None
    ), "The installed firewall CLI must report confirmed enforcement"
    return hashlib.sha256(
        subprocess.check_output([cli, "export"], timeout=15)
    ).hexdigest()


def boot_id(value):
    identifier = UUID(value)
    assert identifier.int != 0, "The boot ID must be a nonzero UUID"
    return str(identifier)


def require_web_closed():
    listeners = subprocess.check_output(
        ["/usr/bin/ss", "-H", "-ltn", "sport = :24817"], timeout=15
    )
    assert not os.path.lexists(MARKER) and not listeners.strip(), (
        "Web still has a gate or listener"
    )


def verify_after_reboot(checkpoint):
    previous = json.loads(checkpoint.read_text())
    current_boot = boot_id(BOOT_ID.read_text().strip())
    assert boot_id(previous["boot_id"]) != current_boot, "The guest did not reboot"
    state = subprocess.check_output(
        [
            "systemctl",
            "show",
            "--all",
            "--property=LoadState,ActiveState,ExecMainStartTimestampMonotonic",
            WEB_UNIT,
        ],
        text=True,
        timeout=15,
    )
    assert set(state.splitlines()) == {
        "LoadState=loaded",
        "ActiveState=inactive",
        "ExecMainStartTimestampMonotonic=0",
    }, "Expected a loaded, inactive Web unit with no recorded start"
    require_web_closed()
    assert enforcing_backup_digest() == previous["policy_sha256"], (
        "Confirmed rules changed across reboot"
    )
    print(
        "PASS Web remains disabled after reboot and the independent CLI reports the same enforcing rules"
    )


def verify_image_policy(administrator, reader, confirmed):
    repository = "registry.test/palladium/fixture"
    saved = confirmed.get("image_policy", {}).get("image_rules", {})
    assert repository not in saved and not confirmed.get("containers")

    def cli_backup():
        output = subprocess.check_output(
            ["/usr/bin/palladium-firewalld", "api"],
            input=json.dumps({"version": 2, "op": "export"}) + "\n",
            text=True,
            timeout=15,
        )
        reply = json.loads(output)
        assert reply["ok"]
        return reply["result"]

    def replacement(rules):
        return {
            "expected_revision": administrator.call("firewall/status")["rules_revision"],
            "backup": {**confirmed, "image_policy": {"version": 1, "image_rules": rules}},
        }

    def begin(fields):
        preview = administrator.call("firewall/validate-replace", {"op": "validate_replace", **fields})
        assert preview["can_activate"] and preview["image_policy_effective"] is False
        applied = administrator.call("firewall/replace", {"op": "replace", **fields})
        assert applied["pending"]["deadline"]
        return applied["pending"]["revision"]

    def finish(operation, revision):
        administrator.call(f"firewall/{operation}", {"op": operation, "pending_revision": revision})
        assert not administrator.call("firewall/status").get("pending")

    sites = ["10.211.0.2", "2001:db8::42"]
    rules = {**saved, repository: {"mode": "limit", "sites": sites}}
    fields = replacement(rules)
    assert administrator.call("firewall/export") == cli_backup() == confirmed
    reader.call("firewall/replace", {"op": "replace", **fields}, status=403)
    trial = begin(fields)
    assert cli_backup() == confirmed
    finish("confirm", trial)
    saved_backup = fields["backup"]
    assert administrator.call("firewall/export") == cli_backup() == saved_backup
    rows = administrator.call("firewall/rules")["image_rules"]
    (row,) = [entry for entry in rows if entry["repository"] == repository]
    assert row["saved_mode"] == "limit" and row["sites"] == sites
    assert row["effective_mode"] is None and row["coverage"] == "unsupported"
    administrator.call("firewall/replace", {"op": "replace", **fields}, status=409)

    edit = replacement({**rules, repository: {"mode": "except", "sites": sites}})
    finish("rollback", begin(edit))
    assert administrator.call("firewall/export") == cli_backup() == saved_backup

    finish("confirm", begin(replacement(saved)))
    assert administrator.call("firewall/export") == cli_backup() == confirmed
    print("PASS Web image policy confirmation, stale revision refusal, rollback and CLI parity")


def verify(database, *, checkpoint=None):
    assert os.geteuid() == 0
    assert no_listener() and not MARKER.exists()
    administrator = Browser()
    reader = Browser()
    admin_key = next(
        line for line in run_web("recover").splitlines() if line.startswith("admin.")
    )
    reader_key = run_web("grant-reader", "smoke").strip()

    administrator.call("firewall/status", status=401)
    administrator.call(
        "auth/login",
        {"token": admin_key},
        status=403,
        origin="http://example.test",
        csrf="login",
    )
    assert administrator.login(admin_key) == "administrator"
    assert reader.login(reader_key) == "reader"
    reader.call("firewall/export", status=403)
    assert "policy.manage" not in reader.call("firewall/capabilities")["permissions"]
    assert (
        administrator.call("firewall/status")["on"] == local("status")["result"]["on"]
    )

    status = administrator.call("firewall/status")
    target = {"kind": "application", "id": "test.web-managed"}
    apply = {
        "op": "apply",
        "target": target,
        "expected_revision": status["rules_revision"],
        "expected_incarnation": None,
        "rule": {"mode": "block", "sites": []},
    }
    reader.call("firewall/apply", apply, status=403)
    administrator.call("firewall/apply", apply, status=403, csrf="wrong")
    first = administrator.call("firewall/apply", apply)
    assert (
        first["pending"]["revision"]
        == administrator.call("firewall/status")["pending"]["revision"]
    )
    administrator.call(
        "firewall/confirm",
        {"op": "confirm", "pending_revision": first["pending"]["revision"]},
    )
    confirmed = local("export")["result"]
    assert any(rule["app"] == target["id"] for rule in confirmed["policy"]["apps"])
    if checkpoint is not None:
        verify_image_policy(administrator, reader, confirmed)

    administrator.call("firewall/activity", {"op": "activity"})
    with sqlite3.connect(database) as db:
        tick = int(time.time()) - 7200
        db.execute(
            "INSERT INTO events (kind, app, destination, detail, domain, first, last, count) "
            "VALUES (1, ?, ?, ?, ?, ?, ?, 1) ON CONFLICT DO UPDATE SET first=excluded.first, last=excluded.last, count=excluded.count",
            (target["id"], "192.0.2.1", "app:private.test", "private.test", tick, tick),
        )
    query = {"op": "activity", "filter": {"search": target["id"]}}
    visible = administrator.call("firewall/activity", query)
    redacted = reader.call("firewall/activity", query)
    assert visible["entries"][0]["destination"] == "192.0.2.1"
    assert "destination" not in redacted["entries"][0]
    assert redacted["entries"][0]["last"] == tick
    assert redacted["changes_cursor"]
    assert (
        reader.call(
            "firewall/activity-changes",
            {
                "op": "activity_changes",
                "cursor": redacted["changes_cursor"],
            },
        )["upserts"]
        == []
    )
    run_web("revoke-reader", "smoke")
    reader.call("firewall/rules", status=403)
    reader.call("firewall/rules", status=401)

    revision = administrator.call("firewall/status")["rules_revision"]
    administrator.call(
        "firewall/switch", {"op": "switch", "on": False, "expected_revision": revision}
    )
    assert not local("status")["result"]["on"]
    administrator.call("auth/disable", {"confirm": False}, status=400)
    assert administrator.call("auth/disable", {"confirm": True}) == {
        "disabled": True,
        "rollback_checked": True,
    }
    wait(no_listener)
    assert not MARKER.exists()
    assert local("status")["result"]["on"]
    assert local("export")["result"] == confirmed
    if checkpoint is not None:
        require_web_closed()
        evidence = {
            "boot_id": boot_id(BOOT_ID.read_text().strip()),
            "policy_sha256": enforcing_backup_digest(),
        }
        with checkpoint.open("x") as stream:
            json.dump(evidence, stream)
        print("PASS authorized Web disable restored the confirmed policy before reboot")
        return
    subprocess.run(["systemctl", "start", WEB_UNIT], check=True)
    assert no_listener()
    run_web("enable")
    try:
        administrator.call("firewall/status", status=401)
    finally:
        run_web("disable")
    print(
        "PASS signed administration, revocable redacted reads, retained Activity, remote confirmation and web-only rollback/disable"
    )


def verify_shutdown_paths():
    for method in ("local", "disconnected browser"):
        token = next(
            line
            for line in run_web("recover").splitlines()
            if line.startswith("admin.")
        )
        clients = [Browser() for _ in range(20)]
        for client in clients:
            assert client.login(token) == "administrator"
        owner = clients[-1]
        revision = owner.call("firewall/status")["rules_revision"]
        owner.call(
            "firewall/switch",
            {"op": "switch", "on": False, "expected_revision": revision},
        )
        assert not local("status")["result"]["on"]
        if method == "local":
            run_web("disable")
        else:
            cookie = next(
                cookie
                for handler in owner.opener.handlers
                if isinstance(handler, HTTPCookieProcessor)
                for cookie in handler.cookiejar
            )
            body = b'{"confirm":true}'
            with socket.create_connection(("127.0.0.1", 24817), timeout=1) as stream:
                stream.sendall(
                    (
                        f"POST {BASE}auth/disable HTTP/1.1\r\n"
                        "Host: 127.0.0.1:24817\r\n"
                        f"Origin: {ORIGIN}\r\n"
                        "Content-Type: application/json\r\n"
                        f"X-Palladium-CSRF: {owner.csrf}\r\n"
                        f"Cookie: {cookie.name}={cookie.value}\r\n"
                        f"Content-Length: {len(body)}\r\n\r\n"
                    ).encode()
                    + body
                )
                wait(lambda: not MARKER.exists())
            # Disconnect before receiving the shutdown acknowledgment.
        wait(no_listener)
        wait(lambda: local("status")["result"]["on"])
        assert run_web("status").strip() == "disabled"
    print(
        "PASS local and disconnected-browser shutdown roll back pending policy with 20 sessions"
    )


def verify_https():
    import grp
    import tempfile

    config = Path("/etc/palladium/firewall-web.json")
    assert not config.exists()
    with tempfile.TemporaryDirectory(
        prefix="pd143-tls-", dir="/etc/palladium"
    ) as directory:
        folder = Path(directory)
        key = folder / "key.pem"
        cert = folder / "cert.pem"
        gid = grp.getgrnam("palladium-web").gr_gid
        os.chown(folder, 0, gid)
        folder.chmod(0o750)
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                key,
                "-out",
                cert,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chown(key, 0, gid)
        key.chmod(0o640)
        origin = "https://127.0.0.1:24817"
        config.write_text(
            json.dumps(
                {
                    "bind": "127.0.0.1:24817",
                    "origin": origin,
                    "base": "/managed",
                    "tls": {"certificate": str(cert), "private_key": str(key)},
                }
            )
        )
        try:
            token = next(
                line
                for line in run_web("recover").splitlines()
                if line.startswith("admin.")
            )
            browser = Browser(
                origin, "/managed", ssl.create_default_context(cafile=str(cert))
            )
            assert browser.login(token) == "administrator"
            assert any(
                cookie.secure and cookie.discard and cookie.path == "/managed/"
                for handler in browser.opener.handlers
                if isinstance(handler, HTTPCookieProcessor)
                for cookie in handler.cookiejar
            )
            assert (
                browser.call("firewall/status")["on"] == local("status")["result"]["on"]
            )
            bypass = Browser(origin, "", ssl.create_default_context(cafile=str(cert)))
            bypass.call("firewall/status", status=404)
        finally:
            run_web("disable")
            config.unlink()
    print(
        "PASS HTTPS, Secure prefixed cookie and scoped API under the configured base path"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "database", type=Path, nargs="?", help="Installed local Activity database"
    )
    phases = parser.add_mutually_exclusive_group()
    phases.add_argument("--before-reboot", type=Path, metavar="CHECKPOINT")
    phases.add_argument("--after-reboot", type=Path, metavar="CHECKPOINT")
    parser.add_argument("--disposable-guest", action="store_true")
    args = parser.parse_args()
    if args.before_reboot is not None or args.after_reboot is not None:
        if not __debug__:
            parser.error("Reboot verification requires Python with assertions enabled")
        if not args.disposable_guest:
            parser.error("Reboot verification requires --disposable-guest")
        if (
            os.getuid() != 0
            or os.geteuid() != 0
            or os.listdir("/sys/class/net") != ["lo"]
        ):
            parser.error("Reboot verification requires a root shell in a no-NIC guest")
        try:
            subprocess.run(
                ["/usr/bin/systemd-detect-virt", "--vm", "--quiet"],
                check=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            parser.error("Reboot verification requires a detectable virtual machine")
        os.environ.pop("PALLADIUM_FIREWALL_SOCKET", None)
    if args.after_reboot is not None:
        if args.database is not None:
            parser.error("--after-reboot takes only a checkpoint")
        verify_after_reboot(args.after_reboot)
        return
    if args.database is None:
        parser.error("The Activity database path is required")
    if args.before_reboot is not None and os.path.lexists(args.before_reboot):
        parser.error("The reboot checkpoint must be a new file")
    assert os.geteuid() == 0 and not MARKER.exists() and no_listener()
    try:
        verify(args.database, checkpoint=args.before_reboot)
        if args.before_reboot is None:
            verify_shutdown_paths()
            verify_https()
    finally:
        if MARKER.exists():
            run_web("disable")


if __name__ == "__main__":
    main()
