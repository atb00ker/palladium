"""Privileged entry point. No request selects a directory, parser, command or raw policy."""

import fcntl
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .policy import DIRECTORY, decode_rules, inspect_policy

SECURITY = Path("/sys/kernel/security/apparmor")
COMPILE = [
    "-Q",
    "-S",
    "--warn=rule-not-enforced",
    "--warn=rule-downgraded",
    "--Werror=rule-not-enforced",
    "--Werror=rule-downgraded",
]


def run_parser(directory, options, data):
    parser = next(
        (
            path
            for path in (
                "/usr/sbin/apparmor_parser",
                "/sbin/apparmor_parser",
                "/usr/bin/apparmor_parser",
            )
            if Path(path).is_file()
        ),
        None,
    )
    if not parser:
        raise ValueError("Install the AppArmor parser to apply changes.")
    try:
        result = subprocess.run(
            [parser, "-K", *options],
            check=False,
            input=data,
            cwd=directory,
            capture_output=True,
            timeout=30,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError("AppArmor took too long to respond.") from error
    if result.returncode:
        raise ValueError(
            "AppArmor rejected this policy. Ask an administrator to check the profile."
        )
    return result.stdout


def check_loaded(name, security, rules):
    expected = f"{name} (enforce)\n"
    with (security / "profiles").open(errors="replace") as profiles:
        if expected not in profiles:
            raise ValueError(
                "This profile is not loaded in enforce mode. Check it with aa-status."
            )
    if any(rule.kind == "network" for rule in rules):
        for folder in ("network_v8", "network"):
            mask = security / "features" / folder / "af_mask"
            if mask.is_file() and {"inet", "inet6"}.issubset(mask.read_text().split()):
                return
        raise ValueError(
            "This kernel does not advertise IPv4 and IPv6 socket controls."
        )


def install_local(path, data, info):
    if data is None:
        path.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".palladium-", delete=False
    ) as stage:
        temporary = Path(stage.name)
        try:
            stage.write(data)
            stage.flush()
            if info:
                os.fchown(stage.fileno(), info.st_uid, info.st_gid)
            os.fchmod(stage.fileno(), (info.st_mode & 0o777) if info else 0o644)
            os.fsync(stage.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def sync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def commit(directory, security, filename, revision, rules):
    policy = inspect_policy(filename, directory, trusted=True)
    if policy.profile.revision != revision:
        raise ValueError(
            "Another edit changed this profile. Refresh and review it again."
        )
    name = policy.profile.name
    check_loaded(name, security, rules)
    path = directory / "local" / filename
    info = path.stat() if policy.local is not None else None
    if info and (os.listxattr(path) or info.st_mode & 0o7000):
        raise ValueError(
            "This local file has special permissions or attributes. Ask an administrator to edit it."
        )
    updated = policy.updated(rules)
    candidate = policy.preview(updated)
    for source in (policy.source, candidate):
        names = run_parser(directory, ["-Q", "-N"], source).splitlines()
        if names != [name.encode()]:
            raise ValueError(
                "The parser found an unexpected profile. No changes were made."
            )
    # Prepare both binaries before touching disk. Loading either skips all caches.
    original = run_parser(directory, COMPILE, policy.source)
    replacement = run_parser(directory, COMPILE, candidate)
    if not replacement or not original:
        raise ValueError("AppArmor did not compile a complete profile.")
    if policy != inspect_policy(filename, directory, trusted=True):
        raise ValueError("Policy files changed during review. Refresh before retrying.")
    check_loaded(name, security, rules)
    install_local(path, updated, info)
    try:
        sync_directory(path.parent)
        run_parser(directory, ["-r", "-B"], replacement)
        check_loaded(name, security, rules)
    except (OSError, ValueError) as error:
        try:
            install_local(path, policy.local, info)
            sync_directory(path.parent)
            run_parser(directory, ["-r", "-B"], original)
            check_loaded(name, security, ())
        except (OSError, ValueError) as rollback:
            raise ValueError(
                "Recovery incomplete. Ask an administrator to verify the local file and reload AppArmor now."
            ) from rollback
        raise ValueError(
            "Reload failed. The previous disk policy was restored and reloaded."
        ) from error


def apply_request(
    payload, directory=DIRECTORY, security=SECURITY, lock=Path("/run/palladium.lock")
):
    if len(payload) > 131072:
        raise ValueError("Request too large.")
    try:
        request = json.loads(payload)
    except (ValueError, RecursionError) as error:
        raise ValueError("Invalid request.") from error
    if not isinstance(request, list) or len(request) != 3:
        raise ValueError("Expected one profile change.")
    filename, revision, items = request
    rules = decode_rules(items)
    descriptor = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        commit(directory, security, filename, revision, rules)
    finally:
        os.close(descriptor)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 1:
        sys.exit("Use the installed Palladium authorization helper.")
    try:
        apply_request(sys.stdin.buffer.read(131073))
    except ValueError as error:
        print(str(error))
        return 1
    except BlockingIOError:
        print("Another change is in progress. Refresh and try again.")
        return 1
    except OSError:
        print(
            "Cannot access AppArmor or its policy files. Ask an administrator to check the installation."
        )
        return 1
    return 0
