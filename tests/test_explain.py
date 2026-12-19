import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from palladium import system
from palladium.explain import explain_line
from palladium.model import Rule
from palladium.policy import make_tail


class Explanations(unittest.TestCase):
    def test_qualifiers_and_execution(self):
        self.assertEqual(
            explain_line('audit deny owner "/srv/My Notes/**" rw,'),
            "Block read, write · /srv/My Notes (all descendants) (owner only) (audited)",
        )
        self.assertIn("run unconfined", explain_line("/opt/editor Ux,"))
        self.assertIn("IPv6", explain_line("network inet6 stream,"))
        self.assertIsNone(explain_line("network inet6 stream peer=(ip=::1),"))

    def test_real_discovery_separates_rules(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(system, "DIRECTORY", Path(root)),
        ):
            directory = Path(root)
            (directory / "local").mkdir()
            (directory / "example").write_text("""profile example {
  #include <abstractions/base>
  /usr/share/example/* r,
  audit deny network inet,
  signal (receive),
  include if exists <local/example>
}
""")
            (directory / "browser").write_text(
                "profile browser flags=(unconfined) {\n}\n"
            )
            rules = (Rule("folder", "/home/example", "readonly"),)
            (directory / "local/example").write_bytes(
                b"/srv/reports/ rw,\n" + make_tail(rules, False)
            )
            profiles, _ = system.discover()
            editable, browser = profiles
            self.assertEqual(editable.rules, rules)
            self.assertIn(
                "Allow read · /usr/share/example (direct files)", editable.existing
            )
            self.assertIn("Block IPv4 sockets (audited)", editable.existing)
            self.assertIn(
                "Allow read, write · /srv/reports (folder itself)", editable.existing
            )
            self.assertIn("expert review", editable.existing[-1])
            self.assertIn("signal (receive)", editable.sources)
            self.assertNotIn("/home/example", editable.sources)
            self.assertTrue(browser.problem)
            self.assertIn("unconfined", browser.sources)
