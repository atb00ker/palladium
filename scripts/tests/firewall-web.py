"""Exercise the installed web service in a disposable headless Linux guest."""

import http.cookiejar
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener

ORIGIN = "http://127.0.0.1:24817"
SOCKET = Path("/run/palladium/firewall.sock")
MARKER = Path("/var/lib/palladium-web/gate/enabled")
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


def verify(database):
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
    subprocess.run(["systemctl", "start", "palladium-firewall-web.service"], check=True)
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


if __name__ == "__main__":
    assert os.geteuid() == 0 and not MARKER.exists() and no_listener()
    try:
        verify(Path(sys.argv[1]))
        verify_shutdown_paths()
        verify_https()
    finally:
        if MARKER.exists():
            run_web("disable")
