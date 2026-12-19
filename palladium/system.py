"""Unprivileged desktop adapter. The helper rechecks all decisions at apply time."""

import json
import subprocess
from dataclasses import asdict
from pathlib import Path

from .explain import describe_policy
from .model import Profile
from .policy import DIRECTORY, FILENAME, inspect_policy, read_policy

HELPER = Path("/usr/local/lib/palladium/apply")
PKEXEC = Path("/usr/bin/pkexec")


def discover() -> tuple[list[Profile], str]:
    try:
        entries = sorted(DIRECTORY.iterdir())
    except OSError:
        return (
            [],
            "AppArmor profiles are unavailable. Check the AppArmor installation or try practice mode.",
        )
    profiles = []
    for path in entries:
        if not FILENAME.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            continue
        try:
            profiles.append(describe_policy(inspect_policy(path.name, DIRECTORY)))
        except (ValueError, OSError) as error:
            reason = (
                str(error)
                if isinstance(error, ValueError)
                else "This profile cannot be read."
            )
            try:
                source = read_policy(path).decode(errors="replace")
            except (OSError, ValueError):
                source = ""
            profiles.append(
                Profile(path.name, path.name, problem=reason, sources=source)
            )
    profiles.sort(key=lambda profile: (bool(profile.problem), profile.name.lower()))
    try:
        enabled = (
            Path("/sys/module/apparmor/parameters/enabled").read_text().strip() == "Y"
        )
    except OSError:
        enabled = False
    if not enabled:
        return (
            profiles,
            "Cannot confirm AppArmor is enabled. Check your Linux security settings.",
        )
    if not HELPER.is_file() or not PKEXEC.is_file():
        return profiles, "Install Palladium and pkexec to apply changes."
    return profiles, ""


def apply(profile, rules):
    request = json.dumps(
        [profile.filename, profile.revision, [asdict(rule) for rule in rules]],
        ensure_ascii=False,
    )
    try:
        result = subprocess.run(
            [PKEXEC, "--disable-internal-agent", HELPER],
            check=False,
            input=request.encode(),
            capture_output=True,
        )
    except OSError as error:
        raise ValueError(
            "Cannot start the authorization helper. Check the installation."
        ) from error
    if result.returncode == 126:
        raise ValueError("Authorization cancelled. No changes were made.")
    if result.returncode == 127:
        raise ValueError("Authorization failed. Check that a policy agent is running.")
    if result.returncode:
        raise ValueError(
            result.stdout.decode(errors="replace").strip()
            or "Apply failed. Refresh and check the profile before retrying."
        )
    try:
        current = describe_policy(inspect_policy(profile.filename, DIRECTORY))
    except (OSError, ValueError) as error:
        raise ValueError(
            "Applied, but the file cannot be read back. Refresh before editing."
        ) from error
    if current.rules != rules:
        raise ValueError("The file changed after applying. Refresh before editing.")
    return current
