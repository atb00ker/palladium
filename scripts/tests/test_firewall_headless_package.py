"""Verify that the package fixture keeps one unrelated application connection."""

import unittest
from importlib import import_module
from unittest.mock import MagicMock, patch

fixture = import_module("firewall-headless-package")


class UnrelatedApplication(unittest.TestCase):
    def setUp(self):
        self.command = self.enterContext(patch.object(fixture, "run", return_value=MagicMock(returncode=0)))
        self.identity = self.enterContext(patch.object(
            fixture, "application_identity", return_value=(42, "a" * 32),
        ))
        self.connect = self.enterContext(patch.object(fixture.socket, "create_connection"))
        self.stream = self.connect.return_value.__enter__.return_value
        self.reader = self.stream.makefile.return_value.__enter__.return_value
        self.reader.readline.side_effect = lambda _: self.stream.sendall.call_args.args[0]

    def assert_cleaned_up(self):
        unit = next(
            arg.removeprefix("--unit=") for arg in self.command.call_args_list[0].args
            if arg.startswith("--unit=")
        )
        self.command.assert_called_with("systemctl", "stop", unit, check=False)
        self.connect.assert_called_once_with(fixture.CONTROL_ADDRESS, timeout=3)

    def test_only_one_connection_for_fresh_echoes(self):
        compile(fixture.CONTROL_SERVER, "<package control>", "exec")
        with fixture.unrelated_application() as verify:
            verify()
            verify()
        self.assert_cleaned_up()
        self.assertEqual(self.stream.sendall.call_count, 3)
        self.assertEqual(len({call.args[0] for call in self.stream.sendall.call_args_list}), 3)

    def test_restarted_peer_is_rejected_and_cleaned_up(self):
        with (self.assertRaisesRegex(RuntimeError, "changed identity"),
              fixture.unrelated_application() as verify):
            self.identity.return_value = (42, "b" * 32)
            verify()
        self.assert_cleaned_up()
        self.assertEqual(self.stream.sendall.call_count, 1)

    def test_lost_connection_is_rejected_without_reconnecting(self):
        with (self.assertRaisesRegex(RuntimeError, "original connection failed"),
              fixture.unrelated_application() as verify):
            self.reader.readline.side_effect = None
            self.reader.readline.return_value = b""
            verify()
        self.assert_cleaned_up()

    def test_interruption_stops_the_fixture_unit(self):
        with self.assertRaises(KeyboardInterrupt), fixture.unrelated_application():
            raise KeyboardInterrupt
        self.assert_cleaned_up()


if __name__ == "__main__":
    unittest.main()
