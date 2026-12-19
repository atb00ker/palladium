"""The complete set of requests accepted by both the UI and the root helper."""

import unicodedata
from dataclasses import dataclass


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


def check_path(path: str):
    if not path.startswith("/") or any(
        part in ("", ".", "..") for part in path.split("/")[1:]
    ):
        raise ValueError(
            "Choose an absolute path below / without dots or empty segments."
        )
    if any(
        char in '*?[]{}"\\' or unicodedata.category(char).startswith("C")
        for char in path
    ):
        raise ValueError(
            "Choose a literal path without wildcards, quotes, backslashes or hidden characters."
        )
    if len(path.encode()) > 4000:
        raise ValueError("Choose a shorter path.")


def check_pair(first, second):
    if first.path == second.path:
        raise ValueError("This already has a rule. Edit or remove it first.")
    if not first.path or not second.path:
        return
    outer, inner = sorted((first, second), key=lambda rule: len(rule.path))
    if not inner.path.startswith(outer.path + "/"):
        return
    if outer.kind == "directory":
        return
    if outer.kind == "children" and (
        inner.kind != "file" or inner.path.rpartition("/")[0] != outer.path
    ):
        return
    if outer.kind == "file":
        raise ValueError(
            "A file cannot contain another path. Check the selected folder."
        )
    if outer.access == "block":
        raise ValueError(
            "A broader block already covers this path. Narrow that block first."
        )
    if inner.access != "block":
        raise ValueError(
            "This path overlaps a folder rule. Narrow that rule or choose Block Access for an exception."
        )


def render(rules: tuple[Rule, ...]) -> str:
    if len(rules) > 64:
        raise ValueError("Use up to 64 rules per profile.")
    lines = []
    for index, rule in enumerate(rules):
        if not all(
            isinstance(value, str) for value in (rule.kind, rule.path, rule.access)
        ):
            raise ValueError("Invalid rule fields.")
        block = rule.access == "block"
        prefix = "audit deny " if block else ""
        if rule.kind == "network":
            if rule.path or rule.access not in ("allow", "block"):
                raise ValueError("Choose Allow or Block for network access.")
            lines.extend(f"{prefix}network {family},\n" for family in ("inet", "inet6"))
        else:
            suffixes = {
                "file": ("",),
                "directory": ("/",),
                "children": ("/", "/*"),
                "folder": ("/", "/**"),
            }
            masks = {"read": "r", "write": "rw", "readonly": "r", "block": "rwklmx"}
            if rule.kind not in suffixes or rule.access not in masks:
                raise ValueError("Choose a valid file or folder permission.")
            check_path(rule.path)
            for suffix in suffixes[rule.kind]:
                target = f'"{rule.path}{suffix}"'
                lines.append(f"{prefix}{target} {masks[rule.access]},\n")
                if rule.access == "readonly":
                    lines.append(f"audit deny {target} wlk,\n")
        for previous in rules[:index]:
            check_pair(previous, rule)
    policy = "".join(lines)
    if len(policy.encode()) > 32000:
        raise ValueError("These rules are too long. Use fewer or shorter paths.")
    return policy
