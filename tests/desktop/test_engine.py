"""The adapter between the window and palladiumctl."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from palladium import engine
from palladium.engine import Profile, Rule

ITEM = {
    "filename": "example",
    "name": "Example",
    "rules": [
        {"kind": "folder", "path": "/srv/photos", "access": "readonly"},
        {"kind": "network", "access": "block"},
    ],
    "revision": "one",
    "problem": None,
    "existing": ["Allow read · /srv/one"],
    "sources": "text",
}
RULES = (Rule("folder", "/srv/photos", "readonly"), Rule("network", "", "block"))


class EngineTests(unittest.TestCase):
    def fake_command(self, script):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        command = Path(folder.name) / "palladiumctl"
        command.write_text(f"#!/bin/sh\n{script}\n")
        command.chmod(0o755)
        replacement = patch.object(engine, "COMMAND", os.fspath(command))
        replacement.start()
        self.addCleanup(replacement.stop)
        return Path(folder.name)

    def test_real_engine_renders_and_refuses(self):
        self.assertEqual(
            engine.render(RULES),
            '"/srv/photos/" r,\naudit deny "/srv/photos/" wlk,\n'
            '"/srv/photos/**" r,\naudit deny "/srv/photos/**" wlk,\n'
            "audit deny network inet,\naudit deny network inet6,\n",
        )
        with self.assertRaisesRegex(ValueError, "literal path"):
            engine.render((Rule("file", "/srv/*", "read"),))

    def test_discovery_sets_aside_rules_the_window_cannot_show(self):
        advanced = dict(ITEM, name="Advanced", rules=[{"kind": "userns"}])
        owned = dict(ITEM, rules=[dict(ITEM["rules"][0], owner=True)])
        found = {"profiles": [advanced, owned, ITEM], "problem": None}
        self.fake_command(f"cat <<'END'\n{json.dumps(found)}\nEND")
        profiles, problem = engine.discover()
        self.assertEqual(problem, "")
        self.assertEqual(profiles[0].rules, RULES)
        for profile in profiles[1:]:
            self.assertIn("palladiumctl", profile.problem)
            self.assertEqual(profile.rules, ())

    def test_apply_sends_the_reviewed_revision(self):
        folder = self.fake_command(
            f'cat > "$(dirname "$0")/request"; cat <<\'END\'\n{json.dumps(ITEM)}\nEND'
        )
        updated = engine.apply(Profile("example", "Example", revision="zero"), RULES)
        self.assertEqual(updated.rules, RULES)
        self.assertEqual(
            json.loads((folder / "request").read_text()),
            {"filename": "example", "revision": "zero", "rules": ITEM["rules"]},
        )

    def test_failures_become_messages(self):
        self.fake_command("echo 'Authorization cancelled.' >&2; exit 1")
        with self.assertRaisesRegex(ValueError, "cancelled"):
            engine.apply(Profile("example", "Example"), ())
        with (
            patch.object(engine, "COMMAND", "/missing/palladiumctl"),
            self.assertRaisesRegex(ValueError, "installation"),
        ):
            engine.discover()
