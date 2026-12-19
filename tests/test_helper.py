import fcntl
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from palladium import helper, system
from palladium.model import Rule
from palladium.policy import inspect_policy

FILENAME = "usr.bin.notes"
BASE = b"""/usr/bin/notes {
  #include if exists <local/usr.bin.notes>
}
"""
ALLOW = {"kind": "file", "path": "/srv/report", "access": "read"}
BLOCK = {"kind": "network", "path": "", "access": "block"}


class HelperTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.base = self.directory / FILENAME
        self.base.write_bytes(BASE)
        self.local = self.directory / "local" / FILENAME
        self.local.parent.mkdir()
        self.lock = self.directory / "lock"
        self.security = self.directory / "kernel"
        self.security.mkdir()
        self.profiles = self.security / "profiles"
        self.profiles.write_text("/usr/bin/notes (enforce)\n")
        self.loaded = []
        parser = patch.object(helper, "run_parser", side_effect=self.parse)
        self.parser = parser.start()
        self.addCleanup(parser.stop)

    def parse(self, directory, options, data):
        self.assertEqual(directory, self.directory)
        if "-N" in options:
            return b"/usr/bin/notes\n"
        if "-S" in options:
            return b"compiled " + data
        self.assertEqual(options, ["-r", "-B"])
        self.loaded.append(data)

    def current(self):
        return inspect_policy(FILENAME, self.directory).profile

    def submit(self, items, revision=None, filename=FILENAME):
        payload = json.dumps(
            [filename, revision or self.current().revision, items]
        ).encode()
        helper.apply_request(payload, self.directory, self.security, self.lock)

    def test_round_trip(self):
        self.submit([ALLOW])
        self.assertEqual(self.current().rules, (Rule(**ALLOW),))
        self.assertIn(b'"/srv/report" r,', self.loaded[0])
        self.submit([])
        self.assertFalse(self.local.exists())
        self.assertEqual(self.base.read_bytes(), BASE)

    def test_preserves_existing_bytes_and_permissions(self):
        for original in (b"", b"# comment without newline", b"/existing rw,\n"):
            self.local.write_bytes(original)
            self.local.chmod(0o640)
            self.submit([ALLOW])
            self.assertTrue(self.local.read_bytes().startswith(original))
            self.submit([])
            self.assertEqual(self.local.read_bytes(), original)
            self.assertEqual(self.local.stat().st_mode & 0o777, 0o640)

    def test_stale_or_manual_edit(self):
        previous = self.current().revision
        self.base.write_bytes(b"# edit\n" + BASE)
        with self.assertRaisesRegex(ValueError, "Another edit"):
            self.submit([ALLOW], previous)
        self.submit([ALLOW])
        self.local.write_bytes(self.local.read_bytes() + b"# external edit")
        with self.assertRaisesRegex(ValueError, "outside"):
            self.current()

    def test_busy_and_mid_compile_edits(self):
        descriptor = os.open(self.lock, os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.submit([ALLOW])
        finally:
            os.close(descriptor)

        def edit(*args):
            self.local.write_bytes(b"# new")
            return self.parse(*args)

        self.parser.side_effect = edit
        with self.assertRaisesRegex(ValueError, "during review"):
            self.submit([ALLOW])
        self.assertEqual(self.local.read_bytes(), b"# new")

    def test_failed_compile_does_not_write(self):
        self.parser.side_effect = [
            b"/usr/bin/notes",
            b"/usr/bin/notes",
            b"old",
            ValueError("bad"),
        ]
        with self.assertRaisesRegex(ValueError, "bad"):
            self.submit([ALLOW])
        self.assertFalse(self.local.exists())

    def test_reload_failure_and_incomplete_recovery(self):
        self.local.write_bytes(b"# existing")
        for recovery, message in (
            (None, "restored"),
            (OSError(), "Recovery incomplete"),
        ):
            self.parser.side_effect = [
                b"/usr/bin/notes",
                b"/usr/bin/notes",
                b"old",
                b"new",
                ValueError(),
                recovery,
            ]
            with self.assertRaisesRegex(ValueError, message):
                self.submit([ALLOW])
            self.assertEqual(self.local.read_bytes(), b"# existing")
            self.assertEqual(self.parser.call_args.args[-1], b"old")

    def test_mode_and_feature_gates(self):
        with self.assertRaisesRegex(ValueError, "socket"):
            self.submit([BLOCK])
        feature = self.security / "features/network_v8/af_mask"
        feature.parent.mkdir(parents=True)
        feature.write_text("inet inet6")
        self.submit([BLOCK])
        self.profiles.write_text("/usr/bin/notes (complain)\n")
        with self.assertRaisesRegex(ValueError, "enforce"):
            self.submit([])
        self.assertEqual(self.current().rules, (Rule(**BLOCK),))

    def test_rejects_ambiguous_profiles(self):
        for base in (
            BASE * 2,
            BASE.replace(b" {", b" flags=(unconfined) {"),
            BASE.replace(b"local/", b"abstractions/"),
            BASE.replace(b" if exists", b""),
        ):
            self.base.write_bytes(base)
            with self.assertRaises(ValueError):
                self.current()
        self.base.write_bytes(BASE)
        self.parser.side_effect = [b"/usr/bin/notes\nother\n"]
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.submit([ALLOW])

    def test_rejects_untrusted_paths(self):
        for filename in ("../escape", "/etc/passwd", ".", "local/path", "-X", ["bad"]):
            with self.assertRaises(ValueError):
                self.submit([ALLOW], "invalid", filename)
        self.local.symlink_to(self.base)
        with self.assertRaises(OSError):
            self.submit([ALLOW], "invalid")
        self.local.unlink()
        self.local.hardlink_to(self.base)
        with self.assertRaises(ValueError):
            self.current()
        self.local.unlink()
        self.local.parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.submit([ALLOW])
        self.parser.assert_not_called()

    def test_rejects_malformed_and_unbounded_requests(self):
        for data in (b"", b"{}", b"[" * 2000, b"x" * 131073):
            with self.assertRaises(ValueError):
                helper.apply_request(data, self.directory, self.security, self.lock)
        for items in (
            [dict(ALLOW, extra="deny")],
            [ALLOW] * 65,
            [dict(ALLOW, path="/**")],
            [None],
            {},
        ):
            with self.assertRaises(ValueError):
                self.submit(items)
        self.parser.assert_not_called()

    def test_desktop_to_helper(self):
        def authorize(command, input, **kwargs):
            self.assertEqual(
                command, [system.PKEXEC, "--disable-internal-agent", system.HELPER]
            )
            helper.apply_request(input, self.directory, self.security, self.lock)
            return subprocess.CompletedProcess(command, 0)

        with (
            patch.object(system, "DIRECTORY", self.directory),
            patch.object(subprocess, "run", authorize),
        ):
            updated = system.apply(self.current(), (Rule(**ALLOW),))
            self.assertEqual(updated.rules, self.current().rules)
            self.assertEqual(updated.revision, self.current().revision)

    def test_authorization_denied(self):
        for code, message in ((126, "cancelled"), (127, "Authorization failed")):
            with (
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], code),
                ),
                self.assertRaisesRegex(ValueError, message),
            ):
                system.apply(self.current(), (Rule(**ALLOW),))
        self.assertFalse(self.local.exists())
