"""Exercise the local API against the isolated Linux firewall test daemon."""

import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

MANAGER = 60601
VIEWER = 60602
READER = 60603
OPERATOR = 60604
TARGET = {"kind": "application", "id": "test.api-trial"}


def exchange(path, request):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(4)
        stream.connect(str(path))
        stream.sendall(json.dumps(request).encode() + b"\n")
        return json.load(stream.makefile())


def call(path, uid, request):
    if uid == 0:
        return exchange(path, request)
    result = subprocess.run(
        [
            "setpriv",
            f"--reuid={uid}",
            f"--regid={uid}",
            "--clear-groups",
            sys.executable,
            __file__,
            "request",
            str(path),
            json.dumps(request),
        ],
        check=True,
        text=True,
        capture_output=True,
    )
    return json.loads(result.stdout)


def wait_until(check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("timed out waiting for the local API")


def run(path, grants_path, rules_path):
    manager = {
        "uid": MANAGER,
        "grants": ["status.read", "policy.read", "destinations.read", "policy.manage"],
    }
    viewer = {"uid": VIEWER, "grants": ["policy.read"]}
    reader = {"uid": READER, "grants": ["activity.read"]}
    operator = {"uid": OPERATOR, "grants": ["activity.manage"]}

    def write_grants(*principals):
        pending = grants_path.with_suffix(".new")
        with os.fdopen(
            os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
        ) as file:
            json.dump({"version": 1, "principals": principals}, file)
        pending.replace(grants_path)

    def api(uid, op, **fields):
        return call(path, uid, {"version": 2, "op": op, **fields})

    def status():
        return api(0, "status")["result"]

    def trial(session):
        return api(
            MANAGER,
            "apply",
            session=session,
            target=TARGET,
            expected_revision=status()["rules_revision"],
            rule={"mode": "block", "sites": []},
        )["result"]["pending"]["revision"]

    def open_remote_session():
        enrolled = api(MANAGER, "open_remote_session", grants=manager["grants"])
        assert enrolled["result"]["remote_trials"] is True
        return enrolled["result"]["session"]

    def activated():
        document = json.loads(rules_path.read_text())
        return any(rule["app"] == TARGET["id"] for rule in document["rules"]["apps"])

    def admitted():
        try:
            return api(VIEWER, "capabilities")["ok"]
        except subprocess.CalledProcessError:
            return False

    def revoked():
        try:
            return not api(MANAGER, "status")["ok"]
        except subprocess.CalledProcessError as error:
            if "PermissionError" not in error.stderr:
                raise
            return True

    write_grants(manager, viewer, reader, operator)
    wait_until(admitted)
    assert api(VIEWER, "status")["error"]["code"] == "permission_denied"
    assert api(VIEWER, "activity")["error"]["code"] == "permission_denied"
    assert all("sites" not in rule for rule in api(VIEWER, "rules")["result"]["rules"])
    assert any("sites" in rule for rule in api(0, "rules")["result"]["rules"])
    assert not call(path, VIEWER, {"op": "rules"})["ok"]
    scoped = api(0, "open_scoped_session", grants=["policy.read"])["result"]["session"]
    assert api(0, "capabilities", session=scoped)["result"]["permissions"] == [
        "policy.read"
    ]
    assert not any(
        "sites" in rule for rule in api(0, "rules", session=scoped)["result"]["rules"]
    )
    for operation in ("status", "export", "activity", "activity_settings"):
        assert api(0, operation, session=scoped)["error"]["code"] == "permission_denied"
    assert (
        api(0, "switch", session=scoped, on=False, expected_revision="unused")["error"][
            "code"
        ]
        == "permission_denied"
    )
    assert api(0, "open_session", session=scoped)["error"]["code"] == "invalid_request"
    assert (
        api(VIEWER, "open_scoped_session", grants=["policy.manage"])["error"]["code"]
        == "permission_denied"
    )
    assert api(0, "close_session", session=scoped)["ok"]
    assert api(0, "rules", session=scoped)["error"]["code"] == "permission_denied"
    assert api(READER, "rules")["error"]["code"] == "permission_denied"
    traffic = api(READER, "open_session")["result"]["session"]
    page = api(READER, "activity", session=traffic, limit=1)["result"]
    assert page["entries"][0].get("destination") is None
    assert page["entries"][0].get("domain") is None
    older = page["older_cursor"]
    assert older
    other_traffic = api(READER, "open_session")["result"]["session"]
    assert (
        api(READER, "activity", session=other_traffic, before=older, limit=1)["error"][
            "code"
        ]
        == "cursor_reset"
    )
    next_page = api(READER, "activity", session=traffic, before=older, limit=1)[
        "result"
    ]
    assert page["entries"][0]["id"] != next_page["entries"][0]["id"]
    activity_session = api(OPERATOR, "open_session")["result"]["session"]
    revisions = api(OPERATOR, "capabilities")["result"]["revisions"]
    generation = revisions["activity_generation"]
    assert (
        api(OPERATOR, "activity", session=activity_session)["error"]["code"]
        == "permission_denied"
    )
    updated = api(
        OPERATOR,
        "set_activity",
        session=activity_session,
        settings={"retention_days": 7, "allowed": True},
    )["result"]
    assert "entries" not in updated
    assert (
        api(
            OPERATOR,
            "clear_activity",
            session=activity_session,
            expected_generation=generation,
            confirm=False,
        )["error"]["code"]
        == "invalid_request"
    )
    assert (
        api(
            OPERATOR,
            "clear_activity",
            session=activity_session,
            expected_generation="stale",
            confirm=True,
        )["error"]["code"]
        == "stale_revision"
    )

    # Use a fixture older than the default cache TTL without changing the guest clock.
    activity_db = path.parent / "state" / "activity.sqlite"
    now = int(time.time())
    fixture = "test.cache-history"
    with sqlite3.connect(activity_db) as database:
        database.execute(
            "INSERT INTO events (kind, app, destination, detail, domain, first, last, count) "
            "VALUES (1, ?, ?, ?, ?, ?, ?, 1)",
            (
                fixture,
                "192.0.2.1",
                "app:private.test",
                "private.test",
                now - 7200,
                now - 7200,
            ),
        )
    cache = api(READER, "capabilities")["result"]
    assert cache["cache"]["enabled"] and cache["cache"]["activity_ttl_seconds"] == 3600
    assert "activity_sequence" in cache["revisions"]
    assert "activity_sequence" not in api(VIEWER, "capabilities")["result"]["revisions"]
    baseline = api(READER, "activity", session=traffic, filter={"search": fixture})[
        "result"
    ]
    assert len(baseline["entries"]) == 1
    entry_id = baseline["entries"][0]["id"]
    cursor = baseline["changes_cursor"]
    unchanged = api(READER, "activity_changes", session=traffic, cursor=cursor)[
        "result"
    ]
    assert unchanged["upserts"] == unchanged["deleted"] == []
    assert unchanged["changes_cursor"] == cursor
    assert (
        api(READER, "activity_changes", session=other_traffic, cursor=cursor)["error"][
            "code"
        ]
        == "cursor_reset"
    )
    with sqlite3.connect(activity_db) as database:
        database.execute(
            "UPDATE events SET count = 2 WHERE app = ?",
            (fixture,),
        )
    folded = api(READER, "activity_changes", session=traffic, cursor=cursor)["result"]
    assert len(folded["upserts"]) == 1
    assert folded["upserts"][0]["id"] == entry_id and folded["upserts"][0]["count"] == 2
    assert (
        "destination" not in folded["upserts"][0]
        and "domain" not in folded["upserts"][0]
    )
    with sqlite3.connect(activity_db) as database:
        database.execute(
            "UPDATE events SET last = ? WHERE app = ?", (now - 2 * 86400, fixture)
        )
    before_retention = api(READER, "capabilities")["result"]["revisions"][
        "activity_sequence"
    ]
    assert api(
        OPERATOR,
        "set_activity",
        session=activity_session,
        settings={"retention_days": 1, "allowed": True},
    )["ok"]
    assert (
        api(READER, "capabilities")["result"]["revisions"]["activity_sequence"]
        != before_retention
    )
    expired = api(
        READER, "activity_changes", session=traffic, cursor=folded["changes_cursor"]
    )["result"]
    assert expired["upserts"] == [] and expired["deleted"] == [entry_id]
    assert api(
        OPERATOR,
        "clear_activity",
        session=activity_session,
        expected_generation=generation,
        confirm=True,
    )["ok"]
    assert (
        api(
            READER,
            "activity_changes",
            session=traffic,
            cursor=expired["changes_cursor"],
        )["error"]["code"]
        == "cursor_reset"
    )

    assert api(
        OPERATOR,
        "set_activity",
        session=activity_session,
        settings={"retention_days": 7, "allowed": True},
    )["ok"]

    assert (
        exchange(path, {"version": None, "op": "status"})["error"]["code"]
        == "invalid_request"
    )

    original = status()["rules_revision"]
    assert api(VIEWER, "export")["error"]["code"] == "permission_denied"
    backup = api(MANAGER, "export")["result"]
    assert backup["version"] == 2 and "activity" not in backup
    assert api(MANAGER, "validate_replace", expected_revision=original, backup=backup)[
        "result"
    ]["can_activate"]
    unsupported = {**backup, "containers": [{"id": "c1", "rule": {"mode": "block"}}]}
    assert (
        api(
            MANAGER, "validate_replace", expected_revision=original, backup=unsupported
        )["error"]["code"]
        == "unsupported"
    )
    first = open_remote_session()
    other = open_remote_session()
    pending = trial(first)
    assert not activated()
    assert not exchange(path, {"op": "confirm"})["ok"]
    assert (
        api(MANAGER, "confirm", session=other, pending_revision=pending)["error"][
            "code"
        ]
        == "permission_denied"
    )
    assert api(MANAGER, "close_session", session=first)["ok"]
    assert "pending" not in status()
    assert status()["rules_revision"] != original

    trial(other)
    wait_until(lambda: "pending" not in status())
    assert not activated()
    pending = trial(other)
    assert api(MANAGER, "confirm", session=other, pending_revision=pending)["ok"]
    assert activated()
    assert status()["rules_revision"] != original
    replacement = api(
        MANAGER,
        "replace",
        session=other,
        expected_revision=status()["rules_revision"],
        backup=backup,
    )["result"]["pending"]["revision"]
    assert api(MANAGER, "confirm", session=other, pending_revision=replacement)["ok"]
    assert not activated()
    pending = trial(other)
    assert api(MANAGER, "confirm", session=other, pending_revision=pending)["ok"]
    removal = api(
        MANAGER,
        "remove",
        session=other,
        target=TARGET,
        expected_revision=status()["rules_revision"],
    )["result"]["pending"]["revision"]
    assert api(MANAGER, "confirm", session=other, pending_revision=removal)["ok"]
    assert not activated()

    trial(other)
    write_grants(viewer)
    wait_until(revoked)
    wait_until(lambda: "pending" not in status())
    assert not activated()
    assert admitted()
    grants_path.unlink()


if __name__ == "__main__":
    if sys.argv[1] == "request":
        print(json.dumps(exchange(Path(sys.argv[2]), json.loads(sys.argv[3]))))
    else:
        run(*(Path(path) for path in sys.argv[1:]))
