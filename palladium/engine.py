"""Talks to the Rust engine. All AppArmor knowledge and every check live there."""

import json
import os
import subprocess
from dataclasses import dataclass

COMMAND = os.environ.get("PALLADIUMCTL", "/usr/bin/palladiumctl")
PATH_KINDS = ("file", "directory", "children", "folder")


@dataclass(frozen=True)
class Rule:
    kind: str
    path: str
    access: str


@dataclass(frozen=True)
class Profile:
    filename: str
    name: str
    rules: tuple[Rule, ...] = ()
    revision: str = ""
    problem: str = ""
    existing: tuple[str, ...] = ()
    sources: str = ""


def run(*arguments, request=None):
    try:
        result = subprocess.run(
            [COMMAND, *arguments],
            check=False,
            input=None if request is None else json.dumps(request).encode(),
            capture_output=True,
        )
    except OSError as error:
        raise ValueError(
            "Cannot start palladiumctl. Check the Palladium installation."
        ) from error
    if result.returncode:
        raise ValueError(
            result.stderr.decode(errors="replace").strip()
            or "Palladium stopped unexpectedly. Refresh before retrying."
        )
    return json.loads(result.stdout)


def encode_rule(rule):
    if rule.kind == "network":
        return {"kind": rule.kind, "access": rule.access}
    return {"kind": rule.kind, "path": rule.path, "access": rule.access}


def decode_profile(item):
    problem = item["problem"] or ""
    rules = []
    for rule in item["rules"]:
        fields = {"access"} if rule["kind"] == "network" else {"path", "access"}
        if (
            rule["kind"] not in (*PATH_KINDS, "network")
            or set(rule) != {"kind"} | fields
        ):
            problem = (
                "This profile has rules that this window cannot show yet. "
                "Use palladiumctl to review or change them."
            )
            rules = []
            break
        rules.append(Rule(rule["kind"], rule.get("path", ""), rule["access"]))
    return Profile(
        item["filename"],
        item["name"],
        tuple(rules),
        item["revision"],
        problem,
        tuple(item["existing"]),
        item["sources"],
    )


def discover():
    found = run("list")
    profiles = [decode_profile(item) for item in found["profiles"]]
    profiles.sort(key=lambda profile: bool(profile.problem))
    return profiles, found["problem"] or ""


def render(rules):
    return run("review", request=[encode_rule(rule) for rule in rules])["policy"]


def apply(profile, rules):
    request = {
        "filename": profile.filename,
        "revision": profile.revision,
        "rules": [encode_rule(rule) for rule in rules],
    }
    return decode_profile(run("apply", request=request))
