"""Run real parser checks with no cache writes and no kernel loads."""

import os
import subprocess
import unittest
from pathlib import Path

from palladium.model import Rule, render


class ParserTests(unittest.TestCase):
    def test_generated_rules_compile(self):
        parser = Path(os.environ.get("APPARMOR_PARSER", "/usr/sbin/apparmor_parser"))
        directory = Path(os.environ.get("APPARMOR_DIRECTORY", "/etc/apparmor.d"))
        if not parser.exists():
            self.skipTest("Install apparmor_parser for compiler coverage")
        for access in ("allow", "block"):
            rules = (
                Rule("file", "/srv/notes and sketches", "read"),
                Rule("folder", "/srv/uploads", "write"),
                Rule("children", "/srv/inbox", "readonly"),
                Rule("directory", "/srv/archive", "read"),
                Rule("folder", "/srv/private", "block"),
                Rule("network", "", access),
            )
            source = (
                "abi <abi/3.0>,\nprofile palladium-test {\n" + render(rules) + "}\n"
            )
            compiled = subprocess.run(
                [
                    parser,
                    "-K",
                    "-Q",
                    "-S",
                    "-b",
                    directory,
                    "-M",
                    directory / "abi/3.0",
                ],
                input=source.encode(),
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertIn(b"palladium-test", compiled.stdout)
