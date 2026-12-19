"""Recognize a conservative subset of distribution profiles and manage one local tail."""

import hashlib
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from .model import Profile, Rule, render

DIRECTORY = Path("/etc/apparmor.d")
FILENAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,199}")
HEADER = re.compile(
    rb"^[ \t]*(?:profile[ \t]+([\w./+-]+)|(/[\w./+-]+))"
    rb"(?:[ \t]+[^\n]*)?[ \t]+\{[ \t]*(?:#[^\n]*)?$",
    re.MULTILINE,
)
MARKER = b"# Palladium rules v1 "
LIMIT = 1024 * 1024


def encode_rules(rules):
    return json.dumps(
        [asdict(rule) for rule in rules], ensure_ascii=False, separators=(",", ":")
    ).encode()


def decode_rules(data):
    if not isinstance(data, list) or len(data) > 64:
        raise ValueError("Expected a list of up to 64 rules.")
    try:
        rules = tuple(Rule(**item) for item in data)
    except TypeError as error:
        raise ValueError("Invalid rule.") from error
    render(rules)
    return rules


def make_tail(rules, created):
    if not rules:
        return b""
    origin = b"new " if created else b"existing "
    return (
        b"\n" + MARKER + origin + encode_rules(rules) + b"\n" + render(rules).encode()
    )


def split_local(local):
    if local is None or MARKER not in local:
        return local or b"", (), local is None
    prefix, _, content = local.partition(b"\n" + MARKER)
    origin, _, payload = content.partition(b" ")
    created = origin == b"new"
    try:
        rules = decode_rules(json.loads(payload.split(b"\n", 1)[0]))
        if (created and prefix) or prefix + make_tail(rules, created) != local:
            raise ValueError
    except (ValueError, RecursionError) as error:
        raise ValueError(
            "The Palladium section has been edited outside this app. Ask an administrator to review it."
        ) from error
    return prefix, rules, created


def check_owner(info):
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError(
            "An administrator must check policy ownership and write permissions."
        )


def read_policy(path, trusted=False):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Only regular policy files with one link are supported.")
        if trusted:
            check_owner(info)
        data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("This profile is too large to edit safely.")
        return data


@dataclass(frozen=True)
class Policy:
    profile: Profile
    source: bytes
    local: bytes | None
    prefix: bytes
    created: bool
    include: tuple[int, int]

    def updated(self, rules):
        if not rules and self.created:
            return None
        data = self.prefix + make_tail(rules, self.created)
        if len(data) > LIMIT:
            raise ValueError("This change would exceed the local file size limit.")
        return data

    def preview(self, local):
        start, end = self.include
        return self.source[:start] + (local or b"") + b"\n" + self.source[end:]


def inspect_policy(filename, directory=DIRECTORY, trusted=False):
    if (
        not isinstance(filename, str)
        or not FILENAME.fullmatch(filename)
        or filename.endswith(
            (
                ".dpkg-new",
                ".dpkg-old",
                ".dpkg-dist",
                ".rpmnew",
                ".rpmsave",
                ".bak",
                ".orig",
            )
        )
    ):
        raise ValueError("Choose an installed profile.")
    if trusted:
        for path in (directory, directory / "local"):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError(
                    "The profile and local directories must be real directories."
                )
            check_owner(info)
    source = read_policy(directory / filename, trusted)
    headers = list(HEADER.finditer(source))
    if len(headers) != 1:
        raise ValueError(
            "This file needs an expert editor. Palladium supports one simple profile per file."
        )
    header = headers[0]
    name = (header[1] or header[2]).decode("ascii")
    flags = header[0].partition(b"(")[2].partition(b")")[0]
    if re.search(rb"\b(?:unconfined|default_allow)\b", flags):
        raise ValueError(
            "This profile normally allows access by default. Ask your administrator for a maintained enforcing profile."
        )
    if re.search(rb"\bcomplain\b", flags):
        raise ValueError(
            "This profile is set to log missing permissions. Ask your administrator to review it before enforcing rules."
        )
    if re.search(rb"\b(?:kill|prompt)\b", flags):
        raise ValueError(
            "This profile can stop the app or ask for a decision. Choose a standard enforcing profile."
        )
    for marker in ("disable", "force-complain"):
        if os.path.lexists(directory / marker / filename):
            raise ValueError(
                "This profile is disabled or set to log violations. Choose an enforcing profile."
            )
    pattern = (
        rb"^[ \t]*#?include[ \t]+(?:if[ \t]+exists[ \t]+)?<local/"
        + re.escape(filename.encode())
        + rb">[ \t]*(?:#[^\n]*)?$"
    )
    matches = list(re.finditer(pattern, source, re.MULTILINE))
    if len(matches) != 1 or matches[0].start() < header.end():
        raise ValueError(
            "This profile needs a single matching local include. The original file will stay untouched."
        )
    match = matches[0]
    if not re.fullmatch(
        rb"(?:\s|#[^\n]*\n)*\}(?:\s|#[^\n]*\n?)*", source[match.end() :]
    ):
        raise ValueError("Only a final local include in a simple profile is supported.")
    try:
        local = read_policy(directory / "local" / filename, trusted)
    except FileNotFoundError:
        if b"if exists" not in match[0]:
            raise ValueError("The required local file is missing.") from None
        local = None
    prefix, rules, created = split_local(local)
    digest = (
        hashlib.sha256(source).hexdigest()
        + ":"
        + ("-" if local is None else hashlib.sha256(local).hexdigest())
    )
    return Policy(
        Profile(filename, name, rules, digest),
        source,
        local,
        prefix,
        created,
        match.span(),
    )
