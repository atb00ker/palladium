"""Read-only explanations of common on-disk declarations. Never used to apply policy."""

import re
from dataclasses import replace

INCLUDE = re.compile(r'#?include( if exists)?\s+[<"]([^>"]+)[>"]')
RULE = re.compile(r"(?:(audit)\s+)?(?:(allow|deny)\s+)?(?:(owner)\s+)?(.+),")
FILE = re.compile(r'(?:"(/[^"]+)"|(/\S+|@\{\w+\}\S*))\s+([rwalkmxipPuUcC]+)')
PERMISSIONS = {
    "r": "read",
    "w": "write",
    "a": "append",
    "l": "link",
    "k": "lock",
    "m": "map executable code",
    "ix": "run under this profile",
    "px": "run under a separate profile",
    "Px": "run under a separate profile with a cleaned environment",
    "ux": "run unconfined",
    "Ux": "run unconfined with a cleaned environment",
    "cx": "run under a child profile",
    "Cx": "run under a child profile with a cleaned environment",
    "x": "execute",
}
INCLUDES = {
    "abstractions/base": "common libraries, devices and basic system services",
    "abstractions/nameservice": "name resolution and user lookups",
    "abstractions/fonts": "system and user fonts",
    "abstractions/audio": "audio services",
    "abstractions/openssl": "OpenSSL configuration and certificates",
    "abstractions/dbus": "desktop message bus",
}


def describe_target(path):
    for suffix, scope in (
        ("/**", "all descendants"),
        ("/*", "direct files"),
        ("/", "folder itself"),
    ):
        if path.endswith(suffix):
            return f"{path.removesuffix(suffix) or '/'} ({scope})"
    return path


def explain_line(line):
    if include := INCLUDE.fullmatch(line):
        name = include[2]
        label = "Optional include" if include[1] else "Includes"
        return f"{label} {INCLUDES.get(name, name)}"
    rule = RULE.fullmatch(line)
    if not rule:
        return None
    action = "Block" if rule[2] == "deny" else "Allow"
    suffix = (" (owner only)" if rule[3] else "") + (" (audited)" if rule[1] else "")
    if target := FILE.fullmatch(rule[4]):
        tokens = re.findall(r"[ipPuUcC]x|.", target[3])
        if any(token not in PERMISSIONS for token in tokens):
            return None
        permissions = ", ".join(PERMISSIONS[token] for token in tokens)
        path = describe_target(target[1] or target[2])
        return f"{action} {permissions} · {path}{suffix}"
    if network := re.fullmatch(
        r"network(?: (inet6|inet|unix))?(?: (stream|dgram|raw))?", rule[4]
    ):
        family = {"inet": "IPv4", "inet6": "IPv6", "unix": "Unix", None: "network"}[
            network[1]
        ]
        kind = f" {network[2]}" if network[2] else ""
        return f"{action} {family}{kind} sockets{suffix}"
    if capability := re.fullmatch(r"capability (\w+)", rule[4]):
        return f"{action} Linux capability · {capability[1]}{suffix}"
    return None


def describe_policy(policy):
    """Keep administrator content separate from the editable, generated tail."""
    start, end = policy.include
    body = policy.source[:start] + policy.source[end:]
    sources = f"# {policy.profile.filename}\n" + policy.source.decode(errors="replace")
    if policy.prefix:
        sources += f"\n# local/{policy.profile.filename}\n" + policy.prefix.decode(
            errors="replace"
        )
    descriptions = []
    skipped = False
    for raw in (body + b"\n" + policy.prefix).decode(errors="replace").splitlines():
        line = raw.strip()
        if not line or (line.startswith("#") and not line.startswith("#include")):
            continue
        if line.startswith(("abi ", "include <tunables/")) or line == "}":
            continue
        if line.endswith("{") and line.startswith(("/", "profile ")):
            continue
        if len(descriptions) == 100:
            descriptions.append("More declarations are available in the source.")
            break
        explanation = explain_line(line)
        if explanation:
            descriptions.append(explanation)
        else:
            skipped = True
    if skipped:
        descriptions.append(
            "Some declarations need expert review. See the source for details."
        )
    if not descriptions:
        descriptions.append("No additional direct rules found in these files.")
    return replace(policy.profile, existing=tuple(descriptions), sources=sources)
